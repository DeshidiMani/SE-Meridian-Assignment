using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

const string baseUrl = "https://ca-seassessment-api-dev.happywater-190f264d.northcentralus.azurecontainerapps.io";
var apiKey = Environment.GetEnvironmentVariable("SEASSESSMENT_ASSESSMENTAPI__APIKEY")
             ?? "sa_314317d66025427704e780355f802ef1aa9383680685c500107535f5723433fb";

using var http = new HttpClient { BaseAddress = new Uri(baseUrl) };
http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", apiKey);
http.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));

async Task<string> GetWithRetryAsync(string path)
{
    for (var attempt = 0; attempt < 6; attempt++)
    {
        using var resp = await http.GetAsync(path);
        var body = await resp.Content.ReadAsStringAsync();
        if (resp.IsSuccessStatusCode)
        {
            return body;
        }

        if ((int)resp.StatusCode is 429 or >= 500)
        {
            await Task.Delay(TimeSpan.FromSeconds(Math.Min(8, Math.Pow(2, attempt + 1))));
            continue;
        }

        throw new HttpRequestException($"GET {path} failed: {(int)resp.StatusCode} {body}");
    }

    throw new HttpRequestException($"GET {path} exhausted retries.");
}

var pem = await GetWithRetryAsync("/api/v1/private-key");
Console.WriteLine($"Private key length: {pem.Length}");

using var rsa = RSA.Create();
rsa.ImportFromPem(pem);
Console.WriteLine($"RSA key size: {rsa.KeySize}");

var enc = new List<byte[]>();
foreach (var range in new[] { "0-99", "100-199", "200-299", "300-399", "400-499" })
{
    var json = await GetWithRetryAsync($"/api/v1/dataset?batch=true&range={range}");
    using var doc = JsonDocument.Parse(json);
    foreach (var item in doc.RootElement.GetProperty("data").EnumerateArray())
    {
        enc.Add(Convert.FromBase64String(item.GetString()!));
    }
}

static string Sha256Hex(byte[] bytes)
{
    var hash = SHA256.HashData(bytes);
    return Convert.ToHexString(hash).ToLowerInvariant();
}

async Task<JsonDocument> SubmitAsync(string type, string value, string? notes = null)
{
    var payload = JsonSerializer.Serialize(new { type, value, notes });
    for (var attempt = 0; attempt < 6; attempt++)
    {
        using var content = new StringContent(payload, Encoding.UTF8, "application/json");
        using var resp = await http.PostAsync("/api/v1/submit", content);
        var body = await resp.Content.ReadAsStringAsync();
        if (resp.IsSuccessStatusCode)
        {
            return JsonDocument.Parse(body);
        }

        if ((int)resp.StatusCode is 429 or >= 500)
        {
            await Task.Delay(TimeSpan.FromSeconds(Math.Min(8, Math.Pow(2, attempt + 1))));
            continue;
        }

        return JsonDocument.Parse(body);
    }

    throw new HttpRequestException("POST /api/v1/submit exhausted retries.");
}

byte[]? TryConcat(Func<byte[], byte[]> transform)
{
    try
    {
        var acc = new List<byte>();
        foreach (var c in enc)
        {
            var p = transform(c);
            acc.AddRange(p);
        }

        return acc.ToArray();
    }
    catch
    {
        return null;
    }
}

var attempts = new List<(string name, byte[] bytes)>();

var directPkcs = TryConcat(c => rsa.Decrypt(c, RSAEncryptionPadding.Pkcs1));
if (directPkcs is not null) attempts.Add(("direct_pkcs1", directPkcs));

var directOaep1 = TryConcat(c => rsa.Decrypt(c, RSAEncryptionPadding.OaepSHA1));
if (directOaep1 is not null) attempts.Add(("direct_oaep_sha1", directOaep1));

var directOaep256 = TryConcat(c => rsa.Decrypt(c, RSAEncryptionPadding.OaepSHA256));
if (directOaep256 is not null) attempts.Add(("direct_oaep_sha256", directOaep256));

if (enc.Count > 0 && enc[0].Length == 256)
{
    var splitPkcs = TryConcat(c =>
    {
        var b1 = c[..128];
        var b2 = c[128..256];
        var p1 = rsa.Decrypt(b1, RSAEncryptionPadding.Pkcs1);
        var p2 = rsa.Decrypt(b2, RSAEncryptionPadding.Pkcs1);
        return p1.Concat(p2).ToArray();
    });

    if (splitPkcs is not null) attempts.Add(("split128_pkcs1", splitPkcs));

    var splitOaep1 = TryConcat(c =>
    {
        var b1 = c[..128];
        var b2 = c[128..256];
        var p1 = rsa.Decrypt(b1, RSAEncryptionPadding.OaepSHA1);
        var p2 = rsa.Decrypt(b2, RSAEncryptionPadding.OaepSHA1);
        return p1.Concat(p2).ToArray();
    });

    if (splitOaep1 is not null) attempts.Add(("split128_oaep_sha1", splitOaep1));
}

Console.WriteLine($"Decryption candidates: {attempts.Count}");

string? acceptedL2 = null;
foreach (var (name, bytes) in attempts)
{
    var hash = Sha256Hex(bytes);
    Console.WriteLine($"Trying L2: {name} => {hash}");
    var resp = await SubmitAsync("decrypted_hash", hash, name);
    Console.WriteLine(resp.RootElement.GetRawText());
    if (resp.RootElement.TryGetProperty("correct", out var correct) && correct.GetBoolean())
    {
        acceptedL2 = hash;
        await File.WriteAllBytesAsync(Path.Combine("artifacts", "layer2_plain.bin"), bytes);
        await File.WriteAllTextAsync(Path.Combine("artifacts", "layer2_plain.txt"), Encoding.UTF8.GetString(bytes));
        break;
    }
}

var algoCandidates = new List<string>
{
    "rsa", "pkcs1", "pkcs1v15", "rsapkcs1v15", "rsaespkcs1v15",
    "oaep", "sha1", "sha256", "asymmetric", "publickey"
};

if (acceptedL2 is not null)
{
    var plain = await File.ReadAllTextAsync(Path.Combine("artifacts", "layer2_plain.txt"));
    var words = System.Text.RegularExpressions.Regex.Matches(plain, "[A-Za-z]{3,40}")
        .Select(m => m.Value.ToLowerInvariant())
        .Distinct()
        .Take(200)
        .ToList();

    foreach (var w in words)
    {
        if (!algoCandidates.Contains(w))
        {
            algoCandidates.Add(w);
        }
    }
}

var hit3 = false;
try
{
    var bulkReqBody = JsonSerializer.Serialize(new { reason = "algorithm challenge" });
    using (var bulkReqContent = new StringContent(bulkReqBody, Encoding.UTF8, "application/json"))
    using (var bulkReqResp = await http.PostAsync("/api/v1/dataset/jumbo/bulk-request", bulkReqContent))
    {
        var body = await bulkReqResp.Content.ReadAsStringAsync();
        bulkReqResp.EnsureSuccessStatusCode();
        using var tokenDoc = JsonDocument.Parse(body);
        var token = tokenDoc.RootElement.GetProperty("token").GetString()!;

        using var bulkResp = await http.GetAsync($"/api/v1/dataset/jumbo/bulk/{token}");
        var bulkBody = await bulkResp.Content.ReadAsStringAsync();
        bulkResp.EnsureSuccessStatusCode();

        using var bulkDoc = JsonDocument.Parse(bulkBody);
        var records = bulkDoc.RootElement.GetProperty("records");
        Console.WriteLine($"Jumbo records: {records.GetArrayLength()}");

        var countMap = new Dictionary<string, int>(StringComparer.Ordinal);
        var existsSet = new HashSet<string>(StringComparer.Ordinal);
        var latencies = new List<int>(records.GetArrayLength());
        var requestBytes = new List<int>(records.GetArrayLength());

        foreach (var r in records.EnumerateArray())
        {
            var endpoint = r.GetProperty("endpoint").GetString()!;
            var method = r.GetProperty("method").GetString()!;
            var status = r.GetProperty("status_code").GetInt32();
            var segment = r.GetProperty("user_segment").GetString()!;
            var latency = r.GetProperty("latency_ms").GetInt32();
            var reqBytes = r.GetProperty("request_bytes").GetInt32();

            var countKey = $"{segment}|{status}";
            countMap[countKey] = countMap.TryGetValue(countKey, out var c) ? c + 1 : 1;

            var existsKey = $"{endpoint}|{method}|{status}|{segment}";
            existsSet.Add(existsKey);

            latencies.Add(latency);
            requestBytes.Add(reqBytes);
        }

        latencies.Sort();
        requestBytes.Sort();

        static int LowerBound(List<int> a, int x)
        {
            var lo = 0;
            var hi = a.Count;
            while (lo < hi)
            {
                var mid = lo + ((hi - lo) >> 1);
                if (a[mid] < x) lo = mid + 1;
                else hi = mid;
            }

            return lo;
        }

        static int UpperBound(List<int> a, int x)
        {
            var lo = 0;
            var hi = a.Count;
            while (lo < hi)
            {
                var mid = lo + ((hi - lo) >> 1);
                if (a[mid] <= x) lo = mid + 1;
                else hi = mid;
            }

            return lo;
        }

        var queriesJson = await GetWithRetryAsync("/api/v1/challenges/algorithm/queries");
        using var queryDoc = JsonDocument.Parse(queriesJson);
        var queries = queryDoc.RootElement.GetProperty("queries");
        Console.WriteLine($"Algorithm queries: {queries.GetArrayLength()}");

        var answers = new List<int>(queries.GetArrayLength());
        foreach (var q in queries.EnumerateArray())
        {
            var op = q.GetProperty("op").GetString();
            switch (op)
            {
                case "count":
                {
                    var seg = q.GetProperty("user_segment").GetString()!;
                    var status = q.GetProperty("status_code").GetInt32();
                    var key = $"{seg}|{status}";
                    answers.Add(countMap.TryGetValue(key, out var c) ? c : 0);
                    break;
                }
                case "exists":
                {
                    var endpoint = q.GetProperty("endpoint").GetString()!;
                    var method = q.GetProperty("method").GetString()!;
                    var status = q.GetProperty("status_code").GetInt32();
                    var seg = q.GetProperty("user_segment").GetString()!;
                    var key = $"{endpoint}|{method}|{status}|{seg}";
                    answers.Add(existsSet.Contains(key) ? 1 : 0);
                    break;
                }
                case "range_count":
                {
                    var field = q.GetProperty("field").GetString()!;
                    var min = q.GetProperty("min").GetInt32();
                    var max = q.GetProperty("max").GetInt32();
                    var arr = field == "latency_ms" ? latencies : requestBytes;
                    var count = UpperBound(arr, max) - LowerBound(arr, min);
                    answers.Add(count);
                    break;
                }
                default:
                    throw new InvalidOperationException($"Unknown op: {op}");
            }
        }

        var payload = string.Join(",", answers);
        var digest = Sha256Hex(Encoding.UTF8.GetBytes(payload));
        Console.WriteLine($"Algorithm digest: {digest}");
        var resp = await SubmitAsync("algorithm_answer", digest, "jumbo O(N+K)");
        Console.WriteLine(resp.RootElement.GetRawText());
        hit3 = resp.RootElement.TryGetProperty("correct", out var c3) && c3.GetBoolean();
    }
}
catch (Exception ex)
{
    Console.WriteLine($"Layer3 solve error: {ex.Message}");
}

Console.WriteLine($"Layer2 solved: {acceptedL2 is not null}");
Console.WriteLine($"Layer3 solved: {hit3}");
