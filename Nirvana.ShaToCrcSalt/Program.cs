using System.Text;
using Nirvana.ShaToCrcSalt.Cipher;
using Nirvana.ShaToCrcSalt.Extensions;

namespace Nirvana.ShaToCrcSalt;

public class Program 
{
    private static readonly byte[] TokenKey = [
        0xAC, 0x24, 0x9C, 0x69, 0xC7, 0x2C, 0xB3, 0xB4,
        0x4E, 0xC0, 0xCC, 0x6C, 0x54, 0x3A, 0x81, 0x95
    ];

    public static void Main(string[] args)
    {
        var crcSaltConfig = ParseKeyValueFile(args[0]);
        var initializeConfig = ParseKeyValueFile(args[1]);
        
        var authId = GetAuthId(crcSaltConfig);
        var authToken = GetAuthToken(crcSaltConfig);

        var loginSeed = Convert.FromHexString(crcSaltConfig["loginSeed"]);
        
        var seed = AesNoPadding.Encrypt(loginSeed, authToken);
        var targetSign = Convert.FromHexString(crcSaltConfig["sign"]);
        
        var targetSignHex = Convert.ToHexString(targetSign);
        Console.WriteLine($"Target Sign: {targetSignHex}");

        if (args.Length >= 3) {
            Console.WriteLine(IsSignValid(initializeConfig, authId, seed, targetSign, args[2]) ? "Sign is valid." : "Sign is invalid.");
            return;
        }

        Console.WriteLine("Press any key to stop.\n");
        
        var lockObj = new object();
        var totalCount = 0ul;
        var lastReportTime = DateTime.Now;
        
        const int threadCount = 6;
        const ulong batchSize = 10000000;
        
        for (byte prefix = 0x0A; prefix <= 0x0F; prefix++)
        {
            var currentPrefix = prefix;
            Console.WriteLine($"Starting prefix: 0{currentPrefix:X}...");
            
            for (var t = 0; t < threadCount; t++)
            {
                var threadId = t;
                _ = Task.Run(() =>
                {
                    var startIndex = (ulong)threadId * batchSize;
                    var localCount = 0uL;
                    
                    while (true)
                    {
                        for (ulong offset = 0; offset < batchSize; offset++)
                        {
                            var i = startIndex + offset;
                            if (i == ulong.MaxValue)
                            {
                                return;
                            }
                            
                            var bytes = new byte[16];
                            bytes[0] = currentPrefix;
                            
                            bytes[15] = (byte)(i & 0xFF);
                            bytes[14] = (byte)((i >> 8) & 0xFF);
                            bytes[13] = (byte)((i >> 16) & 0xFF);
                            bytes[12] = (byte)((i >> 24) & 0xFF);
                            bytes[11] = (byte)((i >> 32) & 0xFF);
                            bytes[10] = (byte)((i >> 40) & 0xFF);
                            bytes[9] = (byte)((i >> 48) & 0xFF);
                            bytes[8] = (byte)((i >> 56) & 0xFF);
                            
                            var hexString = Convert.ToHexString(bytes);
                            if (IsSignValid(initializeConfig, authId, seed, targetSign, hexString)) {
                                lock (lockObj)
                                {
                                    Console.WriteLine($"\n*** FOUND by thread {threadId}! ***");
                                    Console.WriteLine($"CRC Salt: {hexString}");
                                }
                                Environment.Exit(0);
                            }

                            localCount++;
                        }
                        
                        var newTotal = Interlocked.Add(ref totalCount, localCount);
                        localCount = 0;
                        
                        var now = DateTime.Now;
                        if ((now - lastReportTime).TotalSeconds >= 3)
                        {
                            lock (lockObj)
                            {
                                if ((now - lastReportTime).TotalSeconds >= 3)
                                {
                                    Console.WriteLine($"Progress: {newTotal:N0} attempts, prefix: 0{currentPrefix:X}");
                                    lastReportTime = now;
                                }
                            }
                        }
                        
                        startIndex += threadCount * batchSize;
                        
                        if (startIndex == ulong.MaxValue)
                        {
                            return;
                        }
                    }
                });
            }
            
        }

        while (true) {
            Thread.Sleep(1000);
        }

    }

    private static bool IsSignValid(Dictionary<string, string> initializeConfig, int authId, byte[] seed, byte[] targetSign, string hexString)
    {
        var sign = BuildSign(initializeConfig, authId, seed, hexString).EncodeSha256();
        return sign.SequenceEqual(targetSign);
    }
    
    private static byte[] BuildSign(Dictionary<string, string> initializeConfig, int authId, byte[] seed, string crcSalt)
    {
        var stream = new MemoryStream();
        var encoding = Encoding.UTF8;

        stream.WriteInt(authId);
        stream.WriteBytes(seed);
        stream.WriteBytes(encoding.GetBytes(initializeConfig["GameVersion"]));
        stream.WriteBytes(encoding.GetBytes(initializeConfig["Channel"]));
        stream.WriteBytes(encoding.GetBytes(crcSalt));
        stream.WriteBytes(encoding.GetBytes(initializeConfig["GameVersion2"]));
        stream.WriteBytes(Convert.FromHexString(initializeConfig["McVersionSalt"]));

        return stream.ToArray();
    }

    private static int GetAuthId(Dictionary<string, string> crcSaltConfig)
    {
        var userId = int.Parse(crcSaltConfig["userId"]);
        return Skip32Cipher.Encrypt(userId, "SaintSteve"u8.ToArray());
    }
    
    private static byte[] GetAuthToken(Dictionary<string, string> crcSaltConfig)
    {
        var token = crcSaltConfig["token"];
        return Encoding.ASCII.GetBytes(token).Xor(TokenKey);
    }

    private static Dictionary<string, string> ParseKeyValueFile(string path)
    {
        var config = new Dictionary<string, string>();
        var lines = File.ReadAllLines(path);
        
        foreach (var line in lines)
        {
            var trimmedLine = line.Trim();
            if (string.IsNullOrEmpty(trimmedLine)) {
                continue;
            }
            var parts = trimmedLine.Split([':'], 2);
            if (parts.Length == 2)
            {
                var key = parts[0].Trim();
                var value = parts[1].Trim();
                config[key] = value;
            }
        }
        
        return config;
    }
}

