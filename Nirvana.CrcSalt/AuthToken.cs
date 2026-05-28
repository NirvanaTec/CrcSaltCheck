using System.Text;
using Nirvana.CrcSalt.AuthTokenUtils;

namespace Nirvana.CrcSalt;

public static class AuthToken {
    private static readonly byte[] TokenKey = [
        0xAC, 0x24, 0x9C, 0x69, 0xC7, 0x2C, 0xB3, 0xB4,
        0x4E, 0xC0, 0xCC, 0x6C, 0x54, 0x3A, 0x81, 0x95
    ];

    public static byte[] GetAuthToken(string token)
    {
        return Encoding.ASCII.GetBytes(token).Xor(TokenKey);
    }
}