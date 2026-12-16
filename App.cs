using DnsServerCore.ApplicationCommon;
using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

namespace CloudflareEvade
{
    public sealed class App : IDnsApplication, IDnsPostProcessor
    {
        private static readonly JsonDocumentOptions _jsonOptions = new JsonDocumentOptions
        {
            CommentHandling = JsonCommentHandling.Skip,
            AllowTrailingCommas = true
        };

        // Rangos oficiales de Cloudflare IPv4 como respaldo inicial
        private static readonly string[] _fallbackCloudflareV4Cidrs =
        {
            "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
            "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
            "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
            "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22"
        };

        // Rangos oficiales de Cloudflare IPv6 como respaldo inicial
        private static readonly string[] _fallbackCloudflareV6Cidrs =
        {
            "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32",
            "2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32"
        };

        private IDnsServer _dnsServer;
        private readonly HttpClient _httpClient = new HttpClient { Timeout = TimeSpan.FromSeconds(10) };
        private readonly object _listLock = new object();
        private Timer _updateTimer;
        private int _isUpdating;

        private DateTime _lastCfV4UpdateUtc = DateTime.MinValue;
        private DateTime _lastCfV6UpdateUtc = DateTime.MinValue;
        private string _lastLoggedSummary;

        // Configuración activa
        private volatile bool _enableEvade = true;
        private volatile bool _enableIpv6Evade = true;
        private volatile bool _capTtlOnlyWhenBlocked = true;
        private volatile bool _stripHttpsOnBlock = true;
        private uint _rewriteTtl = 30;
        private string _blocklistUrl = "https://hayahora.futbol/estado/blocked-digi.txt";
        private string _blocklistIpv6Url = string.Empty;
        private string _cloudflareIpv4Url = "https://www.cloudflare.com/ips-v4";
        private string _cloudflareIpv6Url = "https://www.cloudflare.com/ips-v6";

        // Cachés parciales por fuente (protegidas por _listLock)
        private BlocklistEntries _staticEntries = BlocklistEntries.Empty;
        private BlocklistEntries _primaryUrlEntries = BlocklistEntries.Empty;
        private BlocklistEntries _secondaryUrlEntries = BlocklistEntries.Empty;

        // Instantáneas inmutables usadas sin bloqueo en PostProcessAsync
        private volatile HashSet<uint> _blockedIpv4 = new HashSet<uint>();
        private volatile HashSet<UInt128> _blockedIpv6 = new HashSet<UInt128>();
        private volatile Ipv6Cidr[] _blockedIpv6Cidrs = Array.Empty<Ipv6Cidr>();
        private volatile Ipv4Cidr[] _cloudflarePrefixesV4 = ParseCidrsV4(_fallbackCloudflareV4Cidrs);
        private volatile Ipv6Cidr[] _cloudflarePrefixesV6 = ParseCidrsV6(_fallbackCloudflareV6Cidrs);
        private volatile Dictionary<string, RedirectEntry> _redirects = new Dictionary<string, RedirectEntry>(StringComparer.OrdinalIgnoreCase);

        public string Description => "Reescribe al vuelo IPs anycast IPv4 e IPv6 de Cloudflare bloqueadas por operadoras hacia IPs vecinas limpias.";

        public Task InitializeAsync(IDnsServer dnsServer, string config)
        {
            _dnsServer = dnsServer;

            string prevPrimaryUrl = _blocklistUrl;
            string prevSecondaryUrl = _blocklistIpv6Url;

            _enableEvade = true;
            _enableIpv6Evade = true;
            _capTtlOnlyWhenBlocked = true;
            _stripHttpsOnBlock = true;
            _rewriteTtl = 30;
            _blocklistUrl = "https://hayahora.futbol/estado/blocked-digi.txt";
            _blocklistIpv6Url = string.Empty;
            _cloudflareIpv4Url = "https://www.cloudflare.com/ips-v4";
            _cloudflareIpv6Url = "https://www.cloudflare.com/ips-v6";

            int refreshSeconds = 30;
            var newRedirects = new Dictionary<string, RedirectEntry>(StringComparer.OrdinalIgnoreCase);
            var staticLines = new List<string>();

            if (!string.IsNullOrWhiteSpace(config))
            {
                using JsonDocument doc = JsonDocument.Parse(config, _jsonOptions);
                JsonElement root = doc.RootElement;

                if (root.TryGetProperty("enableEvade", out JsonElement el) && el.ValueKind is JsonValueKind.True or JsonValueKind.False)
                    _enableEvade = el.GetBoolean();

                if (root.TryGetProperty("enableIpv6Evade", out el) && el.ValueKind is JsonValueKind.True or JsonValueKind.False)
                    _enableIpv6Evade = el.GetBoolean();

                if (root.TryGetProperty("capTtlOnlyWhenBlocked", out el) && el.ValueKind is JsonValueKind.True or JsonValueKind.False)
                    _capTtlOnlyWhenBlocked = el.GetBoolean();

                if (root.TryGetProperty("stripHttpsOnBlock", out el) && el.ValueKind is JsonValueKind.True or JsonValueKind.False)
                    _stripHttpsOnBlock = el.GetBoolean();

                if (root.TryGetProperty("rewriteTtl", out el) && el.TryGetUInt32(out uint ttl) && ttl > 0)
                    _rewriteTtl = ttl;

                if (root.TryGetProperty("refreshIntervalSeconds", out el) && el.TryGetInt32(out int sec) && sec >= 10)
                    refreshSeconds = sec;

                if (root.TryGetProperty("blocklistUrl", out el) && el.ValueKind == JsonValueKind.String)
                    _blocklistUrl = el.GetString()?.Trim() ?? string.Empty;

                if (root.TryGetProperty("blocklistIpv6Url", out el) && el.ValueKind == JsonValueKind.String)
                    _blocklistIpv6Url = el.GetString()?.Trim() ?? string.Empty;

                if (root.TryGetProperty("cloudflareIpv4Url", out el) && el.ValueKind == JsonValueKind.String)
                    _cloudflareIpv4Url = el.GetString()?.Trim() ?? string.Empty;

                if (root.TryGetProperty("cloudflareIpv6Url", out el) && el.ValueKind == JsonValueKind.String)
                    _cloudflareIpv6Url = el.GetString()?.Trim() ?? string.Empty;

                if (root.TryGetProperty("staticBlockedIps", out el) && el.ValueKind == JsonValueKind.Array)
                {
                    foreach (JsonElement item in el.EnumerateArray())
                    {
                        if (item.ValueKind == JsonValueKind.String)
                            staticLines.Add(item.GetString() ?? string.Empty);
                    }
                }

                if (root.TryGetProperty("redirects", out el) && el.ValueKind == JsonValueKind.Object)
                {
                    foreach (JsonProperty prop in el.EnumerateObject())
                    {
                        IPAddress v4 = null;
                        IPAddress v6 = null;

                        if (prop.Value.ValueKind == JsonValueKind.String)
                        {
                            AssignRedirectIp(prop.Value.GetString(), ref v4, ref v6);
                        }
                        else if (prop.Value.ValueKind == JsonValueKind.Array)
                        {
                            foreach (JsonElement item in prop.Value.EnumerateArray())
                            {
                                if (item.ValueKind == JsonValueKind.String)
                                    AssignRedirectIp(item.GetString(), ref v4, ref v6);
                            }
                        }

                        if (v4 != null || v6 != null)
                            newRedirects[prop.Name.Trim().TrimEnd('.')] = new RedirectEntry(v4, v6);
                    }
                }
            }

            _redirects = newRedirects;

            lock (_listLock)
            {
                _staticEntries = ParseBlocklistLines(staticLines);

                if (!string.Equals(prevPrimaryUrl, _blocklistUrl, StringComparison.Ordinal))
                    _primaryUrlEntries = BlocklistEntries.Empty;

                if (!string.Equals(prevSecondaryUrl, _blocklistIpv6Url, StringComparison.Ordinal))
                    _secondaryUrlEntries = BlocklistEntries.Empty;

                _lastLoggedSummary = null;
                RebuildEffectiveBlocklistsLocked(logIfChanged: false);
            }

            _updateTimer?.Dispose();
            _updateTimer = new Timer(OnTimerTick, null, TimeSpan.Zero, TimeSpan.FromSeconds(refreshSeconds));

            _dnsServer.WriteLog(
                $"CloudflareEvade v1.2 inicializada (enable={_enableEvade}, ipv6={_enableIpv6Evade}, ttl={_rewriteTtl}s, " +
                $"capTtlOnlyWhenBlocked={_capTtlOnlyWhenBlocked}, static={staticLines.Count}, redirects={newRedirects.Count}).");

            return Task.CompletedTask;
        }

        private static void AssignRedirectIp(string raw, ref IPAddress v4, ref IPAddress v6)
        {
            if (string.IsNullOrWhiteSpace(raw) || !IPAddress.TryParse(raw.Trim(), out IPAddress ip))
                return;

            if (ip.AddressFamily == AddressFamily.InterNetwork && v4 == null)
                v4 = ip;
            else if (ip.AddressFamily == AddressFamily.InterNetworkV6 && v6 == null)
                v6 = ip;
        }

        private void OnTimerTick(object state)
        {
            if (Interlocked.Exchange(ref _isUpdating, 1) == 1)
                return;

            _ = RefreshListsAsync();
        }

        private async Task RefreshListsAsync()
        {
            try
            {
                string primaryUrl = _blocklistUrl;
                string secondaryUrl = _blocklistIpv6Url;

                // 1. Descargar lista principal (IPv4 y/o IPv6)
                if (!string.IsNullOrWhiteSpace(primaryUrl))
                {
                    try
                    {
                        string content = await _httpClient.GetStringAsync(primaryUrl).ConfigureAwait(false);
                        BlocklistEntries parsed = ParseBlocklistText(content);

                        lock (_listLock)
                        {
                            _primaryUrlEntries = parsed;
                        }
                    }
                    catch (Exception ex)
                    {
                        _dnsServer?.WriteLog($"CloudflareEvade: error actualizando blocklistUrl (se mantiene la lista anterior): {ex.Message}");
                    }
                }

                // 2. Descargar lista secundaria IPv6 (si está configurada)
                if (!string.IsNullOrWhiteSpace(secondaryUrl))
                {
                    try
                    {
                        string content = await _httpClient.GetStringAsync(secondaryUrl).ConfigureAwait(false);
                        BlocklistEntries parsed = ParseBlocklistText(content);

                        lock (_listLock)
                        {
                            _secondaryUrlEntries = parsed;
                        }
                    }
                    catch (Exception ex)
                    {
                        _dnsServer?.WriteLog($"CloudflareEvade: error actualizando blocklistIpv6Url (se mantiene la lista anterior): {ex.Message}");
                    }
                }

                lock (_listLock)
                {
                    RebuildEffectiveBlocklistsLocked(logIfChanged: true);
                }

                // 3. Actualizar rangos oficiales IPv4 de Cloudflare cada 24 horas
                string cfV4Url = _cloudflareIpv4Url;
                if (!string.IsNullOrWhiteSpace(cfV4Url) && (DateTime.UtcNow - _lastCfV4UpdateUtc) > TimeSpan.FromHours(24))
                {
                    try
                    {
                        string cfContent = await _httpClient.GetStringAsync(cfV4Url).ConfigureAwait(false);
                        Ipv4Cidr[] cidrs = ParseCidrsV4(cfContent.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries));

                        if (cidrs.Length > 0)
                        {
                            _cloudflarePrefixesV4 = cidrs;
                            _lastCfV4UpdateUtc = DateTime.UtcNow;
                            _dnsServer?.WriteLog($"CloudflareEvade: cargados {cidrs.Length} prefijos oficiales IPv4 de Cloudflare.");
                        }
                    }
                    catch (Exception ex)
                    {
                        _dnsServer?.WriteLog($"CloudflareEvade: error actualizando prefijos IPv4 de Cloudflare: {ex.Message}");
                    }
                }

                // 4. Actualizar rangos oficiales IPv6 de Cloudflare cada 24 horas
                string cfV6Url = _cloudflareIpv6Url;
                if (_enableIpv6Evade && !string.IsNullOrWhiteSpace(cfV6Url) && (DateTime.UtcNow - _lastCfV6UpdateUtc) > TimeSpan.FromHours(24))
                {
                    try
                    {
                        string cfContent = await _httpClient.GetStringAsync(cfV6Url).ConfigureAwait(false);
                        Ipv6Cidr[] cidrs = ParseCidrsV6(cfContent.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries));

                        if (cidrs.Length > 0)
                        {
                            _cloudflarePrefixesV6 = cidrs;
                            _lastCfV6UpdateUtc = DateTime.UtcNow;
                            _dnsServer?.WriteLog($"CloudflareEvade: cargados {cidrs.Length} prefijos oficiales IPv6 de Cloudflare.");
                        }
                    }
                    catch (Exception ex)
                    {
                        _dnsServer?.WriteLog($"CloudflareEvade: error actualizando prefijos IPv6 de Cloudflare: {ex.Message}");
                    }
                }
            }
            finally
            {
                Interlocked.Exchange(ref _isUpdating, 0);
            }
        }

        private void RebuildEffectiveBlocklistsLocked(bool logIfChanged)
        {
            var mergedV4 = new HashSet<uint>();
            var mergedV6 = new HashSet<UInt128>();
            var mergedV6Cidrs = new List<Ipv6Cidr>();

            MergeInto(_staticEntries, mergedV4, mergedV6, mergedV6Cidrs);
            MergeInto(_primaryUrlEntries, mergedV4, mergedV6, mergedV6Cidrs);
            MergeInto(_secondaryUrlEntries, mergedV4, mergedV6, mergedV6Cidrs);

            _blockedIpv4 = mergedV4;
            _blockedIpv6 = mergedV6;
            _blockedIpv6Cidrs = mergedV6Cidrs.ToArray();

            if (logIfChanged)
            {
                string summary = $"{mergedV4.Count}|{mergedV6.Count}|{mergedV6Cidrs.Count}";
                if (summary != _lastLoggedSummary)
                {
                    _lastLoggedSummary = summary;
                    _dnsServer?.WriteLog(
                        $"CloudflareEvade: listas activas -> {mergedV4.Count} IPv4, {mergedV6.Count} IPv6, {mergedV6Cidrs.Count} rangos IPv6.");
                }
            }
        }

        private static void MergeInto(BlocklistEntries source, HashSet<uint> v4, HashSet<UInt128> v6, List<Ipv6Cidr> v6Cidrs)
        {
            foreach (uint ip in source.Ipv4)
                v4.Add(ip);

            foreach (UInt128 ip in source.Ipv6)
                v6.Add(ip);

            if (source.Ipv6Cidrs.Count > 0)
                v6Cidrs.AddRange(source.Ipv6Cidrs);
        }

        private static BlocklistEntries ParseBlocklistText(string content)
        {
            var lines = new List<string>();
            using (var reader = new StringReader(content))
            {
                string line;
                while ((line = reader.ReadLine()) != null)
                    lines.Add(line);
            }
            return ParseBlocklistLines(lines);
        }

        private static BlocklistEntries ParseBlocklistLines(IEnumerable<string> lines)
        {
            var v4 = new List<uint>();
            var v6 = new List<UInt128>();
            var v6Cidrs = new List<Ipv6Cidr>();

            foreach (string raw in lines)
            {
                string line = raw.Trim();
                if (line.Length == 0 || line.StartsWith('#'))
                    continue;

                // Permitir comentarios al final de la línea
                int commentIdx = line.IndexOf('#');
                if (commentIdx > 0)
                    line = line.Substring(0, commentIdx).Trim();

                if (line.Contains('/'))
                {
                    if (Ipv6Cidr.TryParse(line, out Ipv6Cidr cidr6))
                        v6Cidrs.Add(cidr6);
                    continue;
                }

                if (IPAddress.TryParse(line, out IPAddress ip))
                {
                    if (ip.AddressFamily == AddressFamily.InterNetwork)
                        v4.Add(Ipv4ToUint(ip));
                    else if (ip.AddressFamily == AddressFamily.InterNetworkV6)
                        v6.Add(Ipv6ToUInt128(ip));
                }
            }

            return new BlocklistEntries(v4, v6, v6Cidrs);
        }

        public Task<DnsDatagram> PostProcessAsync(DnsDatagram request, IPEndPoint remoteEP, DnsTransportProtocol protocol, DnsDatagram response)
        {
            if (!_enableEvade || response.AuthoritativeAnswer || response.RCODE != DnsResponseCode.NoError)
                return Task.FromResult(response);

            if (response.Tag is DnsServerResponseType responseType && responseType == DnsServerResponseType.Blocked)
                return Task.FromResult(response);

            if (request.Question.Count == 0)
                return Task.FromResult(response);

            DnsQuestionRecord question = request.Question[0];
            string qname = question.Name.TrimEnd('.');

            // 1. Redirecciones manuales por dominio (IPv4 y/o IPv6)
            Dictionary<string, RedirectEntry> redirects = _redirects;
            if (redirects.Count > 0 && redirects.TryGetValue(qname, out RedirectEntry redirect))
            {
                if (question.Type == DnsResourceRecordType.A)
                {
                    IReadOnlyList<DnsResourceRecord> forced = redirect.Ipv4 != null
                        ? new[] { new DnsResourceRecord(question.Name, DnsResourceRecordType.A, DnsClass.IN, _rewriteTtl, new DnsARecordData(redirect.Ipv4)) }
                        : Array.Empty<DnsResourceRecord>();
                    return Task.FromResult(BuildResponse(response, forced, clearDnssec: true));
                }

                if (question.Type == DnsResourceRecordType.AAAA)
                {
                    IReadOnlyList<DnsResourceRecord> forced = redirect.Ipv6 != null
                        ? new[] { new DnsResourceRecord(question.Name, DnsResourceRecordType.AAAA, DnsClass.IN, _rewriteTtl, new DnsAAAARecordData(redirect.Ipv6)) }
                        : Array.Empty<DnsResourceRecord>();
                    return Task.FromResult(BuildResponse(response, forced, clearDnssec: true));
                }

                if (question.Type == DnsResourceRecordType.HTTPS)
                {
                    return Task.FromResult(BuildResponse(response, Array.Empty<DnsResourceRecord>(), clearDnssec: true));
                }
            }

            if (response.Answer.Count == 0)
                return Task.FromResult(response);

            HashSet<uint> blockedV4 = _blockedIpv4;
            HashSet<UInt128> blockedV6 = _blockedIpv6;
            Ipv6Cidr[] blockedV6Cidrs = _blockedIpv6Cidrs;
            bool ipv6Enabled = _enableIpv6Evade;

            bool hasAnyBlocks = blockedV4.Count > 0 || (ipv6Enabled && (blockedV6.Count > 0 || blockedV6Cidrs.Length > 0));
            if (_capTtlOnlyWhenBlocked && !hasAnyBlocks)
                return Task.FromResult(response);

            Ipv4Cidr[] cfPrefixesV4 = _cloudflarePrefixesV4;
            Ipv6Cidr[] cfPrefixesV6 = _cloudflarePrefixesV6;

            bool modified = false;
            bool ipRewritten = false;
            HashSet<uint> usedIpsV4 = null;
            HashSet<UInt128> usedIpsV6 = null;
            var newAnswer = new List<DnsResourceRecord>(response.Answer.Count);

            foreach (DnsResourceRecord record in response.Answer)
            {
                if (record.Type == DnsResourceRecordType.A && record.RDATA is DnsARecordData aData &&
                    aData.Address.AddressFamily == AddressFamily.InterNetwork)
                {
                    uint ipVal = Ipv4ToUint(aData.Address);

                    if (TryFindCloudflarePrefixV4(ipVal, cfPrefixesV4, out Ipv4Cidr prefixV4))
                    {
                        usedIpsV4 ??= new HashSet<uint>();
                        uint cappedTtl = Math.Min(record.TTL, _rewriteTtl);

                        if (blockedV4.Contains(ipVal) && prefixV4.TryFindCleanNeighbor(ipVal, blockedV4, usedIpsV4, out uint cleanIp4))
                        {
                            usedIpsV4.Add(cleanIp4);
                            newAnswer.Add(new DnsResourceRecord(record.Name, record.Type, record.Class, cappedTtl, new DnsARecordData(UintToIpv4(cleanIp4))));
                            modified = true;
                            ipRewritten = true;
                            continue;
                        }

                        usedIpsV4.Add(ipVal);
                        if (cappedTtl != record.TTL)
                        {
                            newAnswer.Add(new DnsResourceRecord(record.Name, record.Type, record.Class, cappedTtl, record.RDATA));
                            modified = true;
                            continue;
                        }
                    }
                }
                else if (ipv6Enabled && record.Type == DnsResourceRecordType.AAAA && record.RDATA is DnsAAAARecordData aaaaData &&
                         aaaaData.Address.AddressFamily == AddressFamily.InterNetworkV6)
                {
                    UInt128 ipVal6 = Ipv6ToUInt128(aaaaData.Address);

                    if (TryFindCloudflarePrefixV6(ipVal6, cfPrefixesV6, out Ipv6Cidr prefixV6))
                    {
                        usedIpsV6 ??= new HashSet<UInt128>();
                        uint cappedTtl = Math.Min(record.TTL, _rewriteTtl);

                        if (IsIpv6Blocked(ipVal6, blockedV6, blockedV6Cidrs) &&
                            prefixV6.TryFindCleanNeighbor(ipVal6, blockedV6, blockedV6Cidrs, usedIpsV6, out UInt128 cleanIp6))
                        {
                            usedIpsV6.Add(cleanIp6);
                            newAnswer.Add(new DnsResourceRecord(record.Name, record.Type, record.Class, cappedTtl, new DnsAAAARecordData(UInt128ToIpv6(cleanIp6))));
                            modified = true;
                            ipRewritten = true;
                            continue;
                        }

                        usedIpsV6.Add(ipVal6);
                        if (cappedTtl != record.TTL)
                        {
                            newAnswer.Add(new DnsResourceRecord(record.Name, record.Type, record.Class, cappedTtl, record.RDATA));
                            modified = true;
                            continue;
                        }
                    }
                }
                else if (_stripHttpsOnBlock && hasAnyBlocks && record.Type == DnsResourceRecordType.HTTPS)
                {
                    if (HttpsRecordContainsBlockedIp(record.RDATA?.ToString(), blockedV4, ipv6Enabled, blockedV6, blockedV6Cidrs))
                    {
                        modified = true;
                        ipRewritten = true;
                        continue; // Elimina el registro HTTPS para que el navegador use A/AAAA reescritos
                    }
                }

                newAnswer.Add(record);
            }

            if (!modified)
                return Task.FromResult(response);

            if (ipRewritten)
                newAnswer.RemoveAll(r => r.Type == DnsResourceRecordType.RRSIG);

            return Task.FromResult(BuildResponse(response, newAnswer, clearDnssec: ipRewritten));
        }

        private static DnsDatagram BuildResponse(DnsDatagram original, IReadOnlyList<DnsResourceRecord> answer, bool clearDnssec)
        {
            return new DnsDatagram(
                original.Identifier,
                true,
                original.OPCODE,
                original.AuthoritativeAnswer,
                original.Truncation,
                original.RecursionDesired,
                original.RecursionAvailable,
                clearDnssec ? false : original.AuthenticData,
                original.CheckingDisabled,
                original.RCODE,
                original.Question,
                answer,
                original.Authority,
                original.Additional
            )
            {
                Tag = original.Tag
            };
        }

        private static bool HttpsRecordContainsBlockedIp(
            string rdataText,
            HashSet<uint> blockedV4,
            bool ipv6Enabled,
            HashSet<UInt128> blockedV6,
            Ipv6Cidr[] blockedV6Cidrs)
        {
            if (string.IsNullOrEmpty(rdataText))
                return false;

            if (blockedV4.Count > 0 && ExtractHintValues(rdataText, "ipv4hint=", out string[] v4Hints))
            {
                foreach (string rawIp in v4Hints)
                {
                    if (IPAddress.TryParse(rawIp.Trim(), out IPAddress ip) &&
                        ip.AddressFamily == AddressFamily.InterNetwork &&
                        blockedV4.Contains(Ipv4ToUint(ip)))
                    {
                        return true;
                    }
                }
            }

            if (ipv6Enabled && (blockedV6.Count > 0 || blockedV6Cidrs.Length > 0) &&
                ExtractHintValues(rdataText, "ipv6hint=", out string[] v6Hints))
            {
                foreach (string rawIp in v6Hints)
                {
                    if (IPAddress.TryParse(rawIp.Trim(), out IPAddress ip) &&
                        ip.AddressFamily == AddressFamily.InterNetworkV6 &&
                        IsIpv6Blocked(Ipv6ToUInt128(ip), blockedV6, blockedV6Cidrs))
                    {
                        return true;
                    }
                }
            }

            return false;
        }

        private static bool ExtractHintValues(string rdataText, string key, out string[] values)
        {
            values = null;
            int idx = rdataText.IndexOf(key, StringComparison.OrdinalIgnoreCase);
            if (idx < 0)
                return false;

            string slice = rdataText.Substring(idx + key.Length);
            int spaceIdx = slice.IndexOf(' ');
            if (spaceIdx > 0)
                slice = slice.Substring(0, spaceIdx);

            values = slice.Trim('"').Split(',', StringSplitOptions.RemoveEmptyEntries);
            return values.Length > 0;
        }

        private static bool IsIpv6Blocked(UInt128 ip, HashSet<UInt128> blockedIps, Ipv6Cidr[] blockedCidrs)
        {
            if (blockedIps.Contains(ip))
                return true;

            for (int i = 0; i < blockedCidrs.Length; i++)
            {
                if (blockedCidrs[i].Contains(ip))
                    return true;
            }

            return false;
        }

        private static bool TryFindCloudflarePrefixV4(uint ip, Ipv4Cidr[] prefixes, out Ipv4Cidr matched)
        {
            for (int i = 0; i < prefixes.Length; i++)
            {
                if (prefixes[i].Contains(ip))
                {
                    matched = prefixes[i];
                    return true;
                }
            }

            matched = default;
            return false;
        }

        private static bool TryFindCloudflarePrefixV6(UInt128 ip, Ipv6Cidr[] prefixes, out Ipv6Cidr matched)
        {
            for (int i = 0; i < prefixes.Length; i++)
            {
                if (prefixes[i].Contains(ip))
                {
                    matched = prefixes[i];
                    return true;
                }
            }

            matched = default;
            return false;
        }

        private static Ipv4Cidr[] ParseCidrsV4(IEnumerable<string> lines)
        {
            var list = new List<Ipv4Cidr>();
            foreach (string raw in lines)
            {
                if (Ipv4Cidr.TryParse(raw.Trim(), out Ipv4Cidr cidr))
                    list.Add(cidr);
            }
            return list.ToArray();
        }

        private static Ipv6Cidr[] ParseCidrsV6(IEnumerable<string> lines)
        {
            var list = new List<Ipv6Cidr>();
            foreach (string raw in lines)
            {
                if (Ipv6Cidr.TryParse(raw.Trim(), out Ipv6Cidr cidr))
                    list.Add(cidr);
            }
            return list.ToArray();
        }

        private static uint Ipv4ToUint(IPAddress ip)
        {
            Span<byte> bytes = stackalloc byte[4];
            ip.TryWriteBytes(bytes, out _);
            return BinaryPrimitives.ReadUInt32BigEndian(bytes);
        }

        private static IPAddress UintToIpv4(uint ip)
        {
            Span<byte> bytes = stackalloc byte[4];
            BinaryPrimitives.WriteUInt32BigEndian(bytes, ip);
            return new IPAddress(bytes);
        }

        private static UInt128 Ipv6ToUInt128(IPAddress ip)
        {
            Span<byte> bytes = stackalloc byte[16];
            ip.TryWriteBytes(bytes, out _);
            ulong hi = BinaryPrimitives.ReadUInt64BigEndian(bytes.Slice(0, 8));
            ulong lo = BinaryPrimitives.ReadUInt64BigEndian(bytes.Slice(8, 8));
            return new UInt128(hi, lo);
        }

        private static IPAddress UInt128ToIpv6(UInt128 value)
        {
            Span<byte> bytes = stackalloc byte[16];
            BinaryPrimitives.WriteUInt64BigEndian(bytes.Slice(0, 8), (ulong)(value >> 64));
            BinaryPrimitives.WriteUInt64BigEndian(bytes.Slice(8, 8), (ulong)value);
            return new IPAddress(bytes);
        }

        public void Dispose()
        {
            _updateTimer?.Dispose();
            _httpClient.Dispose();
        }

        private readonly struct RedirectEntry
        {
            public readonly IPAddress Ipv4;
            public readonly IPAddress Ipv6;

            public RedirectEntry(IPAddress ipv4, IPAddress ipv6)
            {
                Ipv4 = ipv4;
                Ipv6 = ipv6;
            }
        }

        private sealed class BlocklistEntries
        {
            public static readonly BlocklistEntries Empty = new BlocklistEntries(
                Array.Empty<uint>(), Array.Empty<UInt128>(), Array.Empty<Ipv6Cidr>());

            public readonly IReadOnlyList<uint> Ipv4;
            public readonly IReadOnlyList<UInt128> Ipv6;
            public readonly IReadOnlyList<Ipv6Cidr> Ipv6Cidrs;

            public BlocklistEntries(IReadOnlyList<uint> ipv4, IReadOnlyList<UInt128> ipv6, IReadOnlyList<Ipv6Cidr> ipv6Cidrs)
            {
                Ipv4 = ipv4;
                Ipv6 = ipv6;
                Ipv6Cidrs = ipv6Cidrs;
            }
        }

        private readonly struct Ipv4Cidr
        {
            public readonly uint Network;
            public readonly uint Mask;
            public readonly uint Broadcast;

            private Ipv4Cidr(uint network, uint mask)
            {
                Network = network;
                Mask = mask;
                Broadcast = network | ~mask;
            }

            public static bool TryParse(string text, out Ipv4Cidr result)
            {
                result = default;
                int slash = text.IndexOf('/');
                if (slash <= 0 || slash >= text.Length - 1)
                    return false;

                if (!IPAddress.TryParse(text.Substring(0, slash), out IPAddress ip) || ip.AddressFamily != AddressFamily.InterNetwork)
                    return false;

                if (!int.TryParse(text.Substring(slash + 1), out int prefix) || prefix < 0 || prefix > 32)
                    return false;

                uint mask = prefix == 0 ? 0u : uint.MaxValue << (32 - prefix);
                result = new Ipv4Cidr(Ipv4ToUint(ip) & mask, mask);
                return true;
            }

            public bool Contains(uint ip) => (ip & Mask) == Network;

            public bool TryFindCleanNeighbor(uint blockedIp, HashSet<uint> blocked, HashSet<uint> used, out uint cleanIp)
            {
                cleanIp = 0;
                if (Broadcast <= Network + 1)
                    return false;

                uint minIp = Network + 1;
                uint maxIp = Broadcast - 1;

                for (uint offset = 1; offset <= 4096; offset++)
                {
                    if (blockedIp <= uint.MaxValue - offset)
                    {
                        uint up = blockedIp + offset;
                        if (up <= maxIp && IsUsable(up, blocked, used))
                        {
                            cleanIp = up;
                            return true;
                        }
                    }

                    if (blockedIp >= offset)
                    {
                        uint down = blockedIp - offset;
                        if (down >= minIp && IsUsable(down, blocked, used))
                        {
                            cleanIp = down;
                            return true;
                        }
                    }
                }

                return false;
            }

            private static bool IsUsable(uint ip, HashSet<uint> blocked, HashSet<uint> used)
            {
                uint lastOctet = ip & 0xFFu;
                if (lastOctet == 0 || lastOctet == 255)
                    return false;

                return !blocked.Contains(ip) && !used.Contains(ip);
            }
        }

        private readonly struct Ipv6Cidr
        {
            private static readonly UInt128 Mask64 = UInt128.MaxValue << 64;
            private static readonly UInt128 Mask48 = UInt128.MaxValue << 80;
            private static readonly UInt128 Subnet64Step = UInt128.One << 64;

            public readonly UInt128 Network;
            public readonly UInt128 Mask;
            public readonly UInt128 Broadcast;

            private Ipv6Cidr(UInt128 network, UInt128 mask)
            {
                Network = network;
                Mask = mask;
                Broadcast = network | ~mask;
            }

            public static bool TryParse(string text, out Ipv6Cidr result)
            {
                result = default;
                int slash = text.IndexOf('/');
                if (slash <= 0 || slash >= text.Length - 1)
                    return false;

                if (!IPAddress.TryParse(text.Substring(0, slash), out IPAddress ip) || ip.AddressFamily != AddressFamily.InterNetworkV6)
                    return false;

                if (!int.TryParse(text.Substring(slash + 1), out int prefix) || prefix < 0 || prefix > 128)
                    return false;

                UInt128 mask = prefix == 0 ? UInt128.Zero : (UInt128.MaxValue << (128 - prefix));
                result = new Ipv6Cidr(Ipv6ToUInt128(ip) & mask, mask);
                return true;
            }

            public bool Contains(UInt128 ip) => (ip & Mask) == Network;

            public bool TryFindCleanNeighbor(
                UInt128 blockedIp,
                HashSet<UInt128> blockedIps,
                Ipv6Cidr[] blockedCidrs,
                HashSet<UInt128> used,
                out UInt128 cleanIp)
            {
                cleanIp = UInt128.Zero;
                if (Broadcast <= Network + 1)
                    return false;

                // 1. Buscar vecino dentro del mismo /64 (mantiene el bloque anycast exacto)
                UInt128 net64 = blockedIp & Mask64;
                UInt128 max64 = net64 | ~Mask64;
                UInt128 minIp = (Network + 1) > (net64 + 1) ? (Network + 1) : (net64 + 1);
                UInt128 maxIp = (Broadcast - 1) < (max64 - 1) ? (Broadcast - 1) : (max64 - 1);

                for (uint offset = 1; offset <= 4096; offset++)
                {
                    if (blockedIp <= UInt128.MaxValue - offset)
                    {
                        UInt128 up = blockedIp + offset;
                        if (up <= maxIp && IsUsable(up, blockedIps, blockedCidrs, used))
                        {
                            cleanIp = up;
                            return true;
                        }
                    }

                    if (blockedIp >= offset)
                    {
                        UInt128 down = blockedIp - offset;
                        if (down >= minIp && IsUsable(down, blockedIps, blockedCidrs, used))
                        {
                            cleanIp = down;
                            return true;
                        }
                    }
                }

                // 2. Si todo el /64 está bloqueado por una regla CIDR, saltar a un /64 vecino dentro del mismo /48
                UInt128 net48 = blockedIp & Mask48;
                for (uint offset = 1; offset <= 256; offset++)
                {
                    UInt128 delta = Subnet64Step * offset;

                    if (blockedIp <= UInt128.MaxValue - delta)
                    {
                        UInt128 up = blockedIp + delta;
                        if ((up & Mask48) == net48 && Contains(up) && IsUsable(up, blockedIps, blockedCidrs, used))
                        {
                            cleanIp = up;
                            return true;
                        }
                    }

                    if (blockedIp >= delta)
                    {
                        UInt128 down = blockedIp - delta;
                        if ((down & Mask48) == net48 && Contains(down) && IsUsable(down, blockedIps, blockedCidrs, used))
                        {
                            cleanIp = down;
                            return true;
                        }
                    }
                }

                return false;
            }

            private static bool IsUsable(UInt128 ip, HashSet<UInt128> blockedIps, Ipv6Cidr[] blockedCidrs, HashSet<UInt128> used)
            {
                ulong hostPart = (ulong)ip;
                if (hostPart == 0 || hostPart == ulong.MaxValue)
                    return false;

                return !IsIpv6Blocked(ip, blockedIps, blockedCidrs) && !used.Contains(ip);
            }
        }
    }
}
