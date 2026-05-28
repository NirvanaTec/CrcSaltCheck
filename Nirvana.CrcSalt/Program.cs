using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.IO.Hashing;
using System.Linq;
using System.Text;
using Nirvana.CrcSalt.AuthTokenUtils;
using Nirvana.CrcSalt.Cipher;

namespace Nirvana.CrcSalt;

public class Program {
    private static readonly byte[] ChaChaNonce = "163 NetEase\n"u8.ToArray();

    public static void Main(string[] args)
    {
        switch (args.Length) {
            case 1: {
                var initPayload = ParseFile(args[0]);
                Console.WriteLine("\n=== InitializeConnection Response ===\n");
                ParseInitPayload(initPayload);
                break;
            }
            case >= 3: {
                var token = args[0];
                var initPayload = ParseFile(args[1]);
                var joinPayloads = new List<byte[]>();
                for (var i = 2; i < args.Length; i++) {
                    joinPayloads.Add(ParseFile(args[i]));
                }

                Console.WriteLine("\n=== InitializeConnection Response ===\n");
                var loginSeed = ParseInitPayload(initPayload);

                Console.WriteLine("\n=== MakeRequest (token + loginSeed) ===\n");
                var joinPayload = joinPayloads.Count == 1 ? joinPayloads[0] : ConcatTcpPayloads(joinPayloads);
                DecryptAndParseJoin(joinPayload, token, loginSeed);
                break;
            }
            default:
                Console.WriteLine("Usage: crcsalt <init_file>");
                Console.WriteLine("Usage: crcsalt <token> <init_file> <join_file> [join_file2 ...]");
                break;
        }
    }

    private static byte[] ParseFile(string filePath)
    {
        Console.WriteLine($"File: {filePath}");
        var rawBytes = LoadBytes(filePath);
        Console.WriteLine($"Parsed bytes: {rawBytes.Length}");
        var payload = ExtractTcpPayload(rawBytes);
        Console.WriteLine($"TCP payload: {payload.Length} bytes");
        return payload;
    }

    private static byte[] ParseInitPayload(byte[] payload)
    {
        if (payload.Length < 2) {
            throw new Exception("Payload too short for length prefix");
        }

        var length = BitConverter.ToInt16(payload, 0);
        Console.WriteLine($"Length prefix: {length}");

        if (length < 272) {
            throw new Exception($"Expected 272 bytes for InitializeConnection, got {length}");
        }

        var dataLen = Math.Min(length, payload.Length - 2);
        var data = new byte[dataLen];
        Array.Copy(payload, 2, data, 0, dataLen);

        var loginSeed = new byte[16];
        Array.Copy(data, 0, loginSeed, 0, 16);

        var signContent = new byte[256];
        Array.Copy(data, 16, signContent, 0, 256);

        Console.WriteLine($"\nloginSeed (16 bytes):    {Convert.ToHexString(loginSeed)}");
        Console.WriteLine($"signContent (256 bytes): {Convert.ToHexString(signContent)}");

        return loginSeed;
    }

    private static void DecryptAndParseJoin(byte[] payload, string token, byte[] loginSeed)
    {
        Console.WriteLine($"token:         {token}");
        Console.WriteLine($"loginSeed:     {Convert.ToHexString(loginSeed)}");

        if (payload.Length < 2) {
            Console.WriteLine("Payload too short");
            return;
        }

        var length = BitConverter.ToInt16(payload, 0);
        Console.WriteLine($"Length prefix: {length}");

        var dataLen = Math.Min(length, payload.Length - 2);
        var encryptedData = new byte[dataLen];
        Array.Copy(payload, 2, encryptedData, 0, dataLen);

        if (dataLen < length) {
            Console.WriteLine($"Warning: payload incomplete ({dataLen}/{length} bytes)");
        }

        var authToken = AuthToken.GetAuthToken(token);
        var key = authToken.CombineWith(loginSeed);

        var packer = new ChaChaPacker(key, ChaChaNonce, false);
        var decrypted = new byte[encryptedData.Length];
        packer.ProcessBytes(encryptedData, 0, encryptedData.Length, decrypted, 0);

        var computedCrc = Crc32.Hash(decrypted.AsSpan(4));
        var storedCrc = new byte[4];
        Array.Copy(decrypted, 0, storedCrc, 0, 4);
        var crcMatch = computedCrc.AsSpan().SequenceEqual(storedCrc);

        switch (crcMatch) {
            case false when dataLen >= length:
                Console.WriteLine("CRC32 mismatch");
                Console.WriteLine($"Stored:    {Convert.ToHexString(storedCrc)}");
                Console.WriteLine($"Computed:  {Convert.ToHexString(computedCrc)}");
                Console.WriteLine($"Decrypted: {Convert.ToHexString(decrypted.AsSpan(0, Math.Min(32, decrypted.Length)))}");
                return;
            case false:
                Console.WriteLine("CRC32 check skipped (incomplete payload)");
                break;
        }

        if (decrypted.Length < 9) {
            Console.WriteLine("Decrypted data too short");
            return;
        }

        var type = decrypted[4];
        Console.WriteLine($"Type: {type}");

        if (type != 9) {
            Console.WriteLine("Unexpected type (expected 9)");
            Console.WriteLine($"Decrypted hex: {Convert.ToHexString(decrypted.AsSpan(0, Math.Min(64, decrypted.Length)))}");
            // return;
        }

        var data = new byte[decrypted.Length - 8];
        Array.Copy(decrypted, 8, data, 0, data.Length);

        Console.WriteLine($"\n=== GenerateJoinMessage ({data.Length} bytes) ===\n");
        ParseJoinMessage(data);
    }

    private static byte[] ConcatTcpPayloads(List<byte[]> payloads)
    {
        var first = payloads[0];
        if (first.Length < 2) {
            return first;
        }

        var length = BitConverter.ToInt16(first, 0);
        var dataLen = Math.Min(length, first.Length - 2);
        var totalLen = dataLen;
        for (var i = 1; i < payloads.Count; i++) {
            totalLen += payloads[i].Length;
        }

        Console.WriteLine($"Concatenating {payloads.Count} TCP payloads: {totalLen} bytes (expected {length})");

        var result = new byte[2 + totalLen];
        Array.Copy(first, 0, result, 0, 2);
        Array.Copy(first, 2, result, 2, dataLen);
        var offset = 2 + dataLen;
        for (var i = 1; i < payloads.Count; i++) {
            Array.Copy(payloads[i], 0, result, offset, payloads[i].Length);
            offset += payloads[i].Length;
        }

        return result;
    }

    private static byte[] LoadBytes(string filePath)
    {
        var text = File.ReadAllText(filePath);
        var firstLine = text.Split('\n', 2).FirstOrDefault()?.TrimEnd('\r') ?? "";
        if (firstLine.Length >= 6 && int.TryParse(firstLine[..4], NumberStyles.HexNumber, null, out _)) {
            Console.WriteLine("Hex dump mode");
            return ParseHexDump(text);
        }

        Console.WriteLine("Raw binary mode");
        return File.ReadAllBytes(filePath);
    }

    private static byte[] ParseHexDump(string text)
    {
        var bytes = new List<byte>();
        foreach (var line in text.Split('\n')) {
            var trimmed = line.TrimEnd('\r');
            if (trimmed.Length < 6) continue;

            var hexPart = trimmed[6..];
            var hexBytes = hexPart.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            foreach (var hex in hexBytes) {
                if (hex.Length == 2 && byte.TryParse(hex, NumberStyles.HexNumber, null, out var b)) {
                    bytes.Add(b);
                }
            }
        }

        return bytes.ToArray();
    }

    private static byte[] ExtractTcpPayload(byte[] rawData)
    {
        if (rawData.Length >= 14 && rawData[12] == 0x08 && rawData[13] == 0x00) {
            var ipHeaderLen = (rawData[14] & 0x0F) * 4;
            var ipTotalLen = (ushort)((rawData[16] << 8) | rawData[17]);

            if (rawData[23] != 6) {
                throw new Exception("Not a TCP packet");
            }

            var tcpOffset = 14 + ipHeaderLen;
            var tcpDataOffset = ((rawData[tcpOffset + 12] >> 4) & 0x0F) * 4;
            var tcpPayloadOffset = tcpOffset + tcpDataOffset;
            var tcpPayloadLen = ipTotalLen - ipHeaderLen - tcpDataOffset;

            Console.WriteLine($"  Src: {rawData[26]}.{rawData[27]}.{rawData[28]}.{rawData[29]}:{(rawData[tcpOffset] << 8) | rawData[tcpOffset + 1]}");
            Console.WriteLine($"  Dst: {rawData[30]}.{rawData[31]}.{rawData[32]}.{rawData[33]}:{(rawData[tcpOffset + 2] << 8) | rawData[tcpOffset + 3]}");

            var payload = new byte[tcpPayloadLen];
            Array.Copy(rawData, tcpPayloadOffset, payload, 0, tcpPayloadLen);
            return payload;
        }

        Console.WriteLine("Raw data (no Ethernet header detected)");
        return rawData;
    }

    private static void ParseJoinMessage(byte[] data)
    {
        Console.WriteLine($"Total length:  {data.Length} bytes");
        Console.WriteLine();
        HexDump(data);
    }

    private static void HexDump(byte[] data, int bytesPerLine = 16)
    {
        var asciis = new StringBuilder();
        for (var i = 0; i < data.Length; i += bytesPerLine) {
            var hex = new StringBuilder();
            var ascii = new StringBuilder();
            var lineLen = Math.Min(bytesPerLine, data.Length - i);

            for (var j = 0; j < bytesPerLine; j++) {
                if (j < lineLen) {
                    hex.Append($"{data[i + j]:X2} ");
                    var ch = (char)data[i + j];
                    ascii.Append(ch is >= ' ' and <= '~' ? ch : '.');
                } else {
                    hex.Append("   ");
                    ascii.Append(' ');
                }

                if (j == 7) hex.Append(' ');
            }

            asciis.Append(ascii);
            Console.WriteLine($"{i:X6}  {hex} |{ascii}|");
        }

        Console.WriteLine($"Total length: {asciis}");
    }
}