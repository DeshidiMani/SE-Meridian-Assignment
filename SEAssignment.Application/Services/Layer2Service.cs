using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using SEAssignment.Application.Abstractions;
using SEAssignment.Application.Models;
using SEAssignment.Domain.Models;

namespace SEAssignment.Application.Services;

public sealed class Layer2Service
{
    private readonly IAssessmentApiClient _apiClient;
    private readonly ILogger<Layer2Service> _logger;

    public Layer2Service(IAssessmentApiClient apiClient, ILogger<Layer2Service> logger)
    {
        _apiClient = apiClient;
        _logger = logger;
    }

    public async Task<DecryptionArtifact> ExecuteAsync(
        EndpointCatalog catalog,
        DatasetArtifact dataset,
        CancellationToken cancellationToken)
    {
        var keyBytes = Array.Empty<byte>();
        var algorithmHint = string.Empty;

        if (!string.IsNullOrWhiteSpace(catalog.DecryptionKeyPath))
        {
            var keyResponse = await _apiClient.SendAsync(
                HttpMethod.Get,
                catalog.DecryptionKeyPath,
                content: null,
                authenticated: true,
                cancellationToken);

            if (keyResponse.IsSuccessStatusCode)
            {
                using var keyJson = keyResponse.TryReadJson();
                if (keyJson is not null)
                {
                    keyBytes = TryExtractKeyBytes(keyJson.RootElement);
                    algorithmHint = TryExtractAlgorithm(keyJson.RootElement) ?? string.Empty;
                }
            }
        }

        var encrypted = TryExtractEncryptedPayload(dataset, algorithmHint);

        if (encrypted.CipherBytes.Length == 0)
        {
            throw new InvalidOperationException("Could not locate encrypted payload in dataset for layer 2.");
        }

        var decryptedBytes = TryDecrypt(encrypted, keyBytes);

        var utf8 = Encoding.UTF8.GetString(decryptedBytes);

        _logger.LogInformation("Layer 2 decryption complete. Algorithm={Algorithm}, Bytes={Bytes}", encrypted.Algorithm, decryptedBytes.Length);

        return new DecryptionArtifact(
            Algorithm: encrypted.Algorithm,
            KeySourcePath: catalog.DecryptionKeyPath,
            DecryptedBytes: decryptedBytes,
            Utf8Text: utf8);
    }

    private static byte[] TryExtractKeyBytes(JsonElement root)
    {
        foreach (var keyName in new[] { "key", "decryptionKey", "secret", "value" })
        {
            if (root.TryGetProperty(keyName, out var prop) && prop.ValueKind == JsonValueKind.String)
            {
                return DecodeFlexibleBytes(prop.GetString());
            }
        }

        return Array.Empty<byte>();
    }

    private static string? TryExtractAlgorithm(JsonElement root)
    {
        foreach (var keyName in new[] { "algorithm", "alg", "cipher" })
        {
            if (root.TryGetProperty(keyName, out var prop) && prop.ValueKind == JsonValueKind.String)
            {
                return prop.GetString();
            }
        }

        return null;
    }

    private static EncryptedPayload TryExtractEncryptedPayload(DatasetArtifact dataset, string algorithmHint)
    {
        JsonDocument? datasetJson = null;
        try
        {
            datasetJson = JsonDocument.Parse(dataset.CombinedBytes);
        }
        catch
        {
            if (!string.IsNullOrWhiteSpace(dataset.CombinedJsonText))
            {
                try
                {
                    datasetJson = JsonDocument.Parse(dataset.CombinedJsonText);
                }
                catch
                {
                    datasetJson = null;
                }
            }
        }

        if (datasetJson is null)
        {
            return new EncryptedPayload(
                Algorithm: string.IsNullOrWhiteSpace(algorithmHint) ? "unknown" : algorithmHint,
                CipherBytes: dataset.CombinedBytes,
                Iv: Array.Empty<byte>(),
                Nonce: Array.Empty<byte>(),
                Tag: Array.Empty<byte>());
        }

        using (datasetJson)
        {
            var root = datasetJson.RootElement;
            var algorithm = TryExtractAlgorithm(root) ?? algorithmHint;
            var cipherText = TryReadString(root, "ciphertext", "encrypted", "payload", "data", "value");
            var ivText = TryReadString(root, "iv", "initializationVector");
            var nonceText = TryReadString(root, "nonce");
            var tagText = TryReadString(root, "tag", "authTag");

            var chunkCipher = TryReadChunkCipherBytes(root);
            if (chunkCipher.Length > 0)
            {
                return new EncryptedPayload(
                    Algorithm: string.IsNullOrWhiteSpace(algorithm) ? "unknown" : algorithm,
                    CipherBytes: chunkCipher,
                    Iv: DecodeFlexibleBytes(ivText),
                    Nonce: DecodeFlexibleBytes(nonceText),
                    Tag: DecodeFlexibleBytes(tagText));
            }

            if (string.IsNullOrWhiteSpace(cipherText)
                && root.ValueKind == JsonValueKind.Object
                && root.TryGetProperty("data", out var dataArray)
                && dataArray.ValueKind == JsonValueKind.Array)
            {
                var chunks = dataArray
                    .EnumerateArray()
                    .Where(x => x.ValueKind == JsonValueKind.String)
                    .Select(x => x.GetString())
                    .Where(x => !string.IsNullOrWhiteSpace(x))
                    .ToList();

                if (chunks.Count > 0)
                {
                    cipherText = string.Concat(chunks);
                }
            }

            if (string.IsNullOrWhiteSpace(cipherText) && root.ValueKind == JsonValueKind.Array && root.GetArrayLength() == 1)
            {
                var first = root[0];
                cipherText = TryReadString(first, "ciphertext", "encrypted", "payload", "data", "value");
                ivText = string.IsNullOrWhiteSpace(ivText) ? TryReadString(first, "iv", "initializationVector") : ivText;
                nonceText = string.IsNullOrWhiteSpace(nonceText) ? TryReadString(first, "nonce") : nonceText;
                tagText = string.IsNullOrWhiteSpace(tagText) ? TryReadString(first, "tag", "authTag") : tagText;
                algorithm = string.IsNullOrWhiteSpace(algorithm) ? TryExtractAlgorithm(first) : algorithm;
            }

            return new EncryptedPayload(
                Algorithm: string.IsNullOrWhiteSpace(algorithm) ? "unknown" : algorithm,
                CipherBytes: DecodeFlexibleBytes(cipherText),
                Iv: DecodeFlexibleBytes(ivText),
                Nonce: DecodeFlexibleBytes(nonceText),
                Tag: DecodeFlexibleBytes(tagText));
        }
    }

    private static byte[] TryReadChunkCipherBytes(JsonElement root)
    {
        if (root.ValueKind != JsonValueKind.Object || !root.TryGetProperty("data", out var dataArray) || dataArray.ValueKind != JsonValueKind.Array)
        {
            return Array.Empty<byte>();
        }

        var buffer = new List<byte>();

        foreach (var item in dataArray.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.String)
            {
                return Array.Empty<byte>();
            }

            var chunk = DecodeFlexibleBytes(item.GetString());
            if (chunk.Length == 0)
            {
                return Array.Empty<byte>();
            }

            buffer.AddRange(chunk);
        }

        return buffer.ToArray();
    }

    private static byte[] TryDecrypt(EncryptedPayload payload, byte[] keyBytes)
    {
        if (keyBytes.Length == 0)
        {
            return payload.CipherBytes;
        }

        var algorithm = payload.Algorithm.ToLowerInvariant();

        if ((algorithm.Contains("gcm") || payload.Tag.Length > 0) && payload.Nonce.Length > 0)
        {
            var plain = new byte[payload.CipherBytes.Length];
            using var aesGcm = new AesGcm(keyBytes, payload.Tag.Length);
            aesGcm.Decrypt(payload.Nonce, payload.CipherBytes, payload.Tag, plain);
            return plain;
        }

        if (algorithm.Contains("cbc") || payload.Iv.Length > 0)
        {
            using var aes = Aes.Create();
            aes.Key = NormalizeKeyLength(keyBytes);
            aes.IV = NormalizeIv(payload.Iv);
            aes.Mode = CipherMode.CBC;
            aes.Padding = PaddingMode.PKCS7;

            using var decryptor = aes.CreateDecryptor();
            return decryptor.TransformFinalBlock(payload.CipherBytes, 0, payload.CipherBytes.Length);
        }

        if (payload.CipherBytes.Length == keyBytes.Length)
        {
            var output = new byte[payload.CipherBytes.Length];
            for (var i = 0; i < payload.CipherBytes.Length; i++)
            {
                output[i] = (byte)(payload.CipherBytes[i] ^ keyBytes[i]);
            }

            return output;
        }

        return payload.CipherBytes;
    }

    private static byte[] NormalizeKeyLength(byte[] key)
    {
        if (key.Length is 16 or 24 or 32)
        {
            return key;
        }

        using var sha = SHA256.Create();
        var hashed = sha.ComputeHash(key);
        return hashed;
    }

    private static byte[] NormalizeIv(byte[] iv)
    {
        if (iv.Length == 16)
        {
            return iv;
        }

        var normalized = new byte[16];
        Array.Copy(iv, normalized, Math.Min(iv.Length, normalized.Length));
        return normalized;
    }

    private static string? TryReadString(JsonElement element, params string[] keys)
    {
        if (element.ValueKind != JsonValueKind.Object)
        {
            return null;
        }

        foreach (var key in keys)
        {
            if (element.TryGetProperty(key, out var prop) && prop.ValueKind == JsonValueKind.String)
            {
                return prop.GetString();
            }
        }

        return null;
    }

    private static byte[] DecodeFlexibleBytes(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return Array.Empty<byte>();
        }

        var candidate = text.Trim();

        try
        {
            return Convert.FromBase64String(candidate);
        }
        catch
        {
        }

        if (candidate.Length % 2 == 0 && candidate.All(IsHex))
        {
            var bytes = new byte[candidate.Length / 2];
            for (var i = 0; i < bytes.Length; i++)
            {
                bytes[i] = Convert.ToByte(candidate.Substring(i * 2, 2), 16);
            }

            return bytes;
        }

        return Encoding.UTF8.GetBytes(candidate);
    }

    private static bool IsHex(char c)
    {
        return c is >= '0' and <= '9'
            || c is >= 'a' and <= 'f'
            || c is >= 'A' and <= 'F';
    }

    private sealed record EncryptedPayload(
        string Algorithm,
        byte[] CipherBytes,
        byte[] Iv,
        byte[] Nonce,
        byte[] Tag);
}
