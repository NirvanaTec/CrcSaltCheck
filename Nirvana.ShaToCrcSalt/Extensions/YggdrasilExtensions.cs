using System.Security.Cryptography;
using System.Text;

namespace Nirvana.ShaToCrcSalt.Extensions;

public static class YggdrasilExtensions {
    extension(byte[] input) {
        public byte[] EncodeSha256()
        {
            return SHA256.HashData(input);
        }
    }

    extension(int value) {
        private byte[] ToByteArray(bool littleEndian = true)
        {
            var bytes = BitConverter.GetBytes(value);
            if (BitConverter.IsLittleEndian != littleEndian) Array.Reverse(bytes);

            return bytes;
        }

        private byte[] ToShortByteArray(bool littleEndian = true)
        {
            var bytes = BitConverter.GetBytes((short)value);
            if (BitConverter.IsLittleEndian != littleEndian) Array.Reverse(bytes);

            return bytes;
        }
    }

    extension(long value) {
        private byte[] ToByteArray(bool littleEndian = true)
        {
            var bytes = BitConverter.GetBytes(value);
            if (BitConverter.IsLittleEndian != littleEndian) Array.Reverse(bytes);

            return bytes;
        }

        public byte[] ToShortByteArray(bool littleEndian = true)
        {
            var bytes = BitConverter.GetBytes((short)value);
            if (BitConverter.IsLittleEndian != littleEndian) Array.Reverse(bytes);

            return bytes;
        }
    }

    extension(MemoryStream stream) {
        public void WriteInt(int value, bool littleEndian = true)
        {
            var bytes = value.ToByteArray(littleEndian);
            stream.Write(bytes);
        }

        private void WriteShort(int value, bool littleEndian = true)
        {
            var bytes = value.ToShortByteArray(littleEndian);
            stream.Write(bytes);
        }

        public void WriteLong(long value, bool littleEndian = true)
        {
            var bytes = value.ToByteArray(littleEndian);
            stream.Write(bytes);
        }

        public void WriteBytes(byte[] data)
        {
            stream.Write(data);
        }

        public void WriteString(string value)
        {
            var bytes = Encoding.UTF8.GetBytes(value);
            stream.WriteByte((byte)bytes.Length);
            stream.Write(bytes);
        }

        public void WriteByteLengthString(string value)
        {
            var bytes = Encoding.UTF8.GetBytes(value);
            stream.WriteByte((byte)bytes.Length);
            stream.Write(bytes);
        }

        public void WriteShortString(string value, bool littleEndian = true)
        {
            var bytes = Encoding.UTF8.GetBytes(value);
            stream.WriteShort(bytes.Length, littleEndian);
            stream.Write(bytes);
        }

        public void WriteShortBytes(byte[] data, bool littleEndian = true)
        {
            stream.WriteShort(data.Length, littleEndian);
            stream.Write(data);
        }
    }
}