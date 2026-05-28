using System.Text;
using Nirvana.Authentication.Http;

namespace Nirvana.Authentication;

public class Program {
    public static void Main(string[] args)
    {
        var body = File.ReadAllBytes(args[0]);
        var decrypted = HttpUtil.HttpDecrypt(body);
        // utf8 decode
        ArgumentNullException.ThrowIfNull(decrypted);
        Console.WriteLine($"Decrypted: {Encoding.UTF8.GetString(decrypted)}");
    }
}