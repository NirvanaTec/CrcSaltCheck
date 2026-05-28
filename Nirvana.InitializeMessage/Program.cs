using System.Globalization;
using System.Text;

namespace Nirvana.InitializeMessage;

public class Program {
    
    public static void Main(string[] args)
    {
        var filePath = args[0];
        Console.WriteLine($"File: {filePath}");

        var rawBytes = LoadBytes(filePath);
        Console.WriteLine($"Parsed bytes: {rawBytes.Length}");

        var payload = ExtractTcpPayload(rawBytes);
        Console.WriteLine($"TCP payload: {payload.Length} bytes");

        Console.WriteLine();
        ParseInitializeMessage(payload);
    }

    private static void ParseInitializeMessage(byte[] payload)
    {
        if (payload.Length < 2) {
            Console.WriteLine("Payload too short for length prefix");
            return;
        }

        var length = BitConverter.ToInt16(payload, 0);
        Console.WriteLine($"Length prefix: {length}");

        var dataLen = Math.Min(length, payload.Length - 2);
        var data = new byte[dataLen];
        Array.Copy(payload, 2, data, 0, dataLen);

        if (dataLen < length) {
            Console.WriteLine($"Warning: payload incomplete ({dataLen}/{length} bytes)");
        }

        Console.WriteLine($"Data length: {dataLen} bytes");
        Console.WriteLine();
        HexDump(data);
        Console.WriteLine();

        var offset = 0;

        if (dataLen < 4) {
            Console.WriteLine("Not enough data for id");
            return;
        }

        var id = BitConverter.ToInt32(data, offset);
        Console.WriteLine($"id:            {id} (0x{id:X8})");
        offset += 4;

        if (dataLen - offset < 16) {
            Console.WriteLine("Not enough data for seed");
            return;
        }

        var seed = new byte[16];
        Array.Copy(data, offset, seed, 0, 16);
        Console.WriteLine($"seed:          {Convert.ToHexString(seed)}");
        offset += 16;

        var gameVersion = ReadShortStringBigEndian(data, offset, out var gameVersionRead);
        offset += gameVersionRead;
        Console.WriteLine($"GameVersion:   \"{gameVersion}\"");

        var channel = ReadByteLengthString(data, offset, out var channelRead);
        offset += channelRead;
        Console.WriteLine($"Channel:       \"{channel}\"");

        if (dataLen - offset < 16) {
            Console.WriteLine("Not enough data for TcpSalt");
            return;
        }

        var tcpSalt = new byte[16];
        Array.Copy(data, offset, tcpSalt, 0, 16);
        Console.WriteLine($"TcpSalt:       {Convert.ToHexString(tcpSalt)}");
        offset += 16;

        var signData = ReadShortBytes(data, offset, out var signDataRead);
        offset += signDataRead;
        Console.WriteLine($"signData:      {Convert.ToHexString(signData)} ({signData.Length} bytes)");

        var profileGameVersion = ReadByteLengthString(data, offset, out var profileGameVersionRead);
        offset += profileGameVersionRead;
        Console.WriteLine($"GameVersion2:  \"{profileGameVersion}\"");

        if (dataLen - offset < 9) {
            Console.WriteLine($"Not enough data for McVersionSalt (need 9, have {dataLen - offset})");
            return;
        }

        var mcVersionSalt = new byte[9];
        Array.Copy(data, offset, mcVersionSalt, 0, 9);
        Console.WriteLine($"McVersionSalt: {Convert.ToHexString(mcVersionSalt)}");
        offset += 9;

        if (offset < dataLen) {
            Console.WriteLine($"Remaining:     {dataLen - offset} bytes");
            Console.WriteLine($"Remaining hex: {Convert.ToHexString(data.AsSpan(offset, dataLen - offset))}");
        }
    }

    private static string ReadShortStringBigEndian(byte[] data, int offset, out int bytesRead)
    {
        if (data.Length - offset < 2) {
            bytesRead = 0;
            return "";
        }

        var length = (data[offset] << 8) | data[offset + 1];
        bytesRead = 2 + length;
        if (data.Length - offset < bytesRead) {
            return Encoding.UTF8.GetString(data, offset + 2, data.Length - offset - 2);
        }

        return Encoding.UTF8.GetString(data, offset + 2, length);
    }

    private static string ReadByteLengthString(byte[] data, int offset, out int bytesRead)
    {
        if (data.Length - offset < 1) {
            bytesRead = 0;
            return "";
        }

        var length = data[offset];
        bytesRead = 1 + length;
        if (data.Length - offset < bytesRead) {
            return Encoding.UTF8.GetString(data, offset + 1, data.Length - offset - 1);
        }

        return Encoding.UTF8.GetString(data, offset + 1, length);
    }

    private static byte[] ReadShortBytes(byte[] data, int offset, out int bytesRead)
    {
        if (data.Length - offset < 2) {
            bytesRead = 0;
            return [];
        }

        var length = BitConverter.ToInt16(data, offset);
        bytesRead = 2 + length;
        if (data.Length - offset < bytesRead) {
            var result = new byte[data.Length - offset - 2];
            Array.Copy(data, offset + 2, result, 0, result.Length);
            return result;
        }

        var bytes = new byte[length];
        Array.Copy(data, offset + 2, bytes, 0, length);
        return bytes;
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

    private static void HexDump(byte[] data, int bytesPerLine = 16)
    {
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

            Console.WriteLine($"{i:X6}  {hex} |{ascii}|");
        }
    }
}