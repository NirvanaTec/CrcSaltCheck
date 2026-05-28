using System;
using System.Collections.Generic;
using System.IO;
using System.Numerics;
using System.Security.Cryptography;
using Org.BouncyCastle.Crypto;

namespace Nirvana.SignDataToSha;

public class Program {
    private const int ClientKeyLength = 19;
    private const int SignLength = 32;

    private const string ClientPrivKeyBase64 = "MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQDobJGIddxcs08xzTIVFanc4/84J1DbxiW7wLokIrap3txzyyMXj+AcDa8jLopLJkMg9rZLzL50Dwp+hmTTgiIcjkM1DVREsRBltzqjVNyiYPL2VGHLn+/eEivjhLNWUMcWrlAoJ5JJBi22oGPLlKDVJpg33JPI5nPZpwufdB0ecn2V0CAeeGyswQyAaqIjoiYOoP3HipjEYGQHp1RsADf4ozGRgv+2HGiSOyhlv00ixnF0nRUTzVh18ka0N3LdLMpAN/YAPkO8tmoWp0asyU3X+nyZFd29povvrRy4rL1lYmo8jdpfpSL+Yk+9+RybjBAhXRx6uDoBxaa2kwE4fyrrAgMBAAECggEAWT42szruHfoLkofDjyz+R/6TZLBT788pdeoOjwl1McyMwTlihA2Oc7cdZFjeaPSMGgAhBwHarx2HXgWkeUIibuyBCcHQdX+3WBb+wPA4t3CaWdMUqecDZzV6/KVbZu0lRKQxyvlGxhtFOjZjmyu6hZ2IHQrpA97Y5N2rLNKcy69W+QYJZappmBfbVgWM0NRmgmpg6siQ0Cm6Ryil3SBAPBVv+EUPiD9jdXbtVq7VwN4YmwUGScp2Fib1oUnqEAja1hfihVnRFQ246nKXhIc/YVrNmwBrxAVwaaPFRka6XjKkSF0WVbpqQLXhbY1fS8FoXGpVhiF6o4rTQJbpQxhQgQKBgQD7XysfPNt9G63gTrkZvjvEk5LKsRG42MAYEkuzxEal9E/AQv0jJrk0f1WO09hCcYQeaOQXhM9mezNQv5jXEnmepXqM3NTw1Di5yh3uvjSXQjdUt+7haNw+QjggBqZxyQZjtadYairSzfmWe7OwJIkCmdgaJKxm4qMExk9kUgApGwKBgQDstBdJHU/KEBqVpsIlu185vFFuaAvxiHjXHqGwytJMQ/5aVqaphIiQCAxaEogPSzPSm28UHVQiZeFO059EKOpSJscW4pV95Dr5BAbHuYecacqnZKbQqb69//Cfpne9tGYXlmP6QnYfPoc4wYfTfPyU2x3KtDhVxtEDutpSNU1ycQKBgBabWn92s66uvJZ9vfvotetZ8ku0XQmoxK3lh1Vlg40NSdbar3Vn2CQ2h3VO7BYdq2oouMq8sQJgdh7+/DnreXChJUJh4ey+yVM8MDD2fjhURjGiUSOIkLYwsmd+8Z0uHRr+jUxQUAWhbJ7yBRkEUCYhu+OuBKtEGrElPKKjFUydAoGAQLj9pQBe0OGWY1U1wRt67k6P9aB9o42tfSTjEXRkDHaLFiibab7TmI6a0gY/Le9iPDREKzvZxY4WDXfQFNMbP1tbFObf+Yxuk6iGMhaI/jvvLdZXxrajcVCKex0JoNWzFMAKlmOV6PUwBFTmzu1eI1XGz6Z3wPycKmjtSY1JoAECgYBBOfaUDMaG1xLzv+q1jPPs2U4lXPK2BXFE5RaliUGC+LIQREXPishII2LYFW3gtXj5QWfIGq6x0d6ca6Bja2vYRDDe5tlT/2VbZahiHpb2PYL/2WgeoHl7sT9Bb/nsKyo85Sv+doop6huy4+aeTiQHgrGR9JYMVBSIx6P8Tt5phA==";

    private static readonly AsymmetricKeyParameter ClientPrivateKey = Rsa.LoadPrivateKey(ClientPrivKeyBase64);
    private static readonly AsymmetricKeyParameter ClientPublicKey = Rsa.DerivePublicKey(ClientPrivateKey);

    public static void Main(string[] args)
    {
        if (args.Length < 1) {
            Console.WriteLine("Usage: SignDataToSalt <message_file>");
            return;
        }

        var fields = ParseTextFile(args[0]);
        Console.WriteLine("\n=== Parsed Fields ===\n");
        foreach (var kv in fields) {
            Console.WriteLine($"  {kv.Key}: {kv.Value}");
        }

        var signData = Convert.FromHexString(fields["signData"].Split(" (")[0]);
        Console.WriteLine($"\nsignData ({signData.Length} bytes): {Convert.ToHexString(signData)}");

        byte[] payload;

        Console.WriteLine("\n=== Method 1: BouncyCastle PKCS1 (ClientPublicKey, forEnc=false) ===\n");
        try {
            var decrypted = Rsa.RsaWithPkcs1(ClientPublicKey, signData, false);
            Console.WriteLine($"Decrypted ({decrypted.Length} bytes): {Convert.ToHexString(decrypted)}");
        } catch (Exception ex) {
            Console.WriteLine($"Failed: {ex.Message}");
        }

        Console.WriteLine("\n=== Method 2: System.Numerics raw c^e mod n ===\n");
        try {
            var rsa = RSA.Create();
            rsa.ImportPkcs8PrivateKey(Convert.FromBase64String(ClientPrivKeyBase64), out _);
            var p = rsa.ExportParameters(true);
            var n = new BigInteger(p.Modulus!, true, true);
            var e = new BigInteger(p.Exponent!, true, true);
            var c = new BigInteger(signData, true, true);
            var m = BigInteger.ModPow(c, e, n);
            var result = m.ToByteArray(true, true);
            Console.WriteLine($"c^e mod n ({result.Length} bytes): {Convert.ToHexString(result)}");

            if (result.Length >= 2 && result[0] == 0x01) {
                var dataStart = Array.IndexOf(result, (byte)0, 1);
                if (dataStart > 0) {
                    payload = result.AsSpan(dataStart + 1).ToArray();
                    Console.WriteLine($"  -> PKCS1 Type 1 padding stripped, payload ({payload.Length} bytes): {Convert.ToHexString(payload)}");
                }
            }
        } catch (Exception ex) {
            Console.WriteLine($"Failed: {ex.Message}");
        }

        Console.WriteLine("\n=== Method 3: Verify BouncyCastle round-trip (sign with ClientPriv, decrypt with ClientPub) ===\n");
        try {
            var testData = new byte[ClientKeyLength + SignLength];
            RandomNumberGenerator.Fill(testData);
            Console.WriteLine($"Original ({testData.Length} bytes): {Convert.ToHexString(testData)}");
            var signed = Rsa.RsaWithPkcs1(ClientPrivateKey, testData, true);
            Console.WriteLine($"Signed ({signed.Length} bytes): {Convert.ToHexString(signed)}");
            var verified = Rsa.RsaWithPkcs1(ClientPublicKey, signed, false);
            Console.WriteLine($"Verified ({verified.Length} bytes): {Convert.ToHexString(verified)}");
            var match = verified.AsSpan().SequenceEqual(testData);
            Console.WriteLine($"Round-trip match: {match}");
        } catch (Exception ex) {
            Console.WriteLine($"Failed: {ex.Message}");
        }

        Console.WriteLine("\n========================================");
        Console.WriteLine("=== RESULT: signData 解密结果 ===");
        Console.WriteLine("========================================\n");

        payload = null!;
        try {
            var decrypted = Rsa.RsaWithPkcs1(ClientPublicKey, signData, false);
            payload = decrypted;
        } catch {
            var rsa = RSA.Create();
            rsa.ImportPkcs8PrivateKey(Convert.FromBase64String(ClientPrivKeyBase64), out _);
            var p = rsa.ExportParameters(true);
            var n = new BigInteger(p.Modulus!, true, true);
            var e = new BigInteger(p.Exponent!, true, true);
            var c = new BigInteger(signData, true, true);
            var m = BigInteger.ModPow(c, e, n);
            var result = m.ToByteArray(true, true);
            if (result.Length >= 2 && result[0] == 0x01) {
                var dataStart = Array.IndexOf(result, (byte)0, 1);
                if (dataStart > 0) {
                    payload = result.AsSpan(dataStart + 1).ToArray();
                }
            }
        }

        if (payload.Length == 0) {
            Console.WriteLine("ERROR: Failed to decrypt signData");
            return;
        }

        Console.WriteLine($"Payload ({payload.Length} bytes): {Convert.ToHexString(payload)}\n");

        if (payload.Length == ClientKeyLength + SignLength) {
            var clientKey = Convert.ToHexString(payload.AsSpan(0, ClientKeyLength));
            var sign = Convert.ToHexString(payload.AsSpan(ClientKeyLength, SignLength));
            Console.WriteLine($"  clientKey ({ClientKeyLength} bytes): {clientKey}");
            Console.WriteLine($"  sign      ({SignLength} bytes):      {sign}");
            Console.WriteLine($"\n  >>> sign (SHA256) = {sign} <<<");
        } else if (payload.Length >= 33 && payload[0] == 0x30 && payload[1] == 0x31) {
            Console.WriteLine("  Payload is ASN.1 DigestInfo(SHA-256) structure:");
            Console.WriteLine($"    Header:  {Convert.ToHexString(payload.AsSpan(0, payload.Length - SignLength))}");
            var sign = Convert.ToHexString(payload.AsSpan(payload.Length - SignLength, SignLength));
            Console.WriteLine($"    Hash:    {sign}");
            Console.WriteLine($"\n  >>> sign (SHA256) = {sign} <<<");
        } else {
            Console.WriteLine($"  Unexpected payload size: {payload.Length} bytes");
            if (payload.Length >= SignLength) {
                var sign = Convert.ToHexString(payload.AsSpan(payload.Length - SignLength, SignLength));
                Console.WriteLine($"  >>> sign (SHA256) = {sign} <<<");
            }
        }
    }

    private static Dictionary<string, string> ParseTextFile(string filePath)
    {
        Console.WriteLine($"File: {filePath}");
        var text = File.ReadAllText(filePath);
        var fields = new Dictionary<string, string>();

        foreach (var line in text.Split('\n')) {
            var trimmed = line.TrimEnd('\r');
            if (string.IsNullOrWhiteSpace(trimmed)) continue;

            var colonIndex = trimmed.IndexOf(':');
            if (colonIndex < 0) continue;

            var key = trimmed[..colonIndex].Trim();
            var value = trimmed[(colonIndex + 1)..].Trim();
            fields[key] = value;
        }

        return fields;
    }
}