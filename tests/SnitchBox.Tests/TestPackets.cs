// Pakete für die Tests: IPv4/IPv6, TCP-SYN, UDP und DNS (von allen Testdateien genutzt).
using System.Buffers.Binary;
using System.Net;
using SnitchBox.Core;

static class TestPackets
{
    public static byte[] V4(byte proto, string src, string dst, byte[] l4)
    {
        var p = new byte[20 + l4.Length];
        p[0] = 0x45; BinaryPrimitives.WriteUInt16BigEndian(p.AsSpan(2), (ushort)p.Length); p[8] = 64; p[9] = proto;
        IPAddress.Parse(src).GetAddressBytes().CopyTo(p, 12); IPAddress.Parse(dst).GetAddressBytes().CopyTo(p, 16);
        BinaryPrimitives.WriteUInt16BigEndian(p.AsSpan(10), Packet.Checksum(p.AsSpan(0, 20)));
        l4.CopyTo(p, 20);
        return p;
    }
    public static byte[] V6(byte proto, string src, string dst, byte[] l4)
    {
        var p = new byte[40 + l4.Length];
        p[0] = 0x60; BinaryPrimitives.WriteUInt16BigEndian(p.AsSpan(4), (ushort)l4.Length); p[6] = proto; p[7] = 64;
        IPAddress.Parse(src).GetAddressBytes().CopyTo(p, 8); IPAddress.Parse(dst).GetAddressBytes().CopyTo(p, 24);
        l4.CopyTo(p, 40);
        return p;
    }
    public static byte[] TcpSyn(ushort sport, ushort dport, uint seq, byte flags = 0x02)
    {
        var t = new byte[20];
        BinaryPrimitives.WriteUInt16BigEndian(t, sport); BinaryPrimitives.WriteUInt16BigEndian(t.AsSpan(2), dport);
        BinaryPrimitives.WriteUInt32BigEndian(t.AsSpan(4), seq); t[12] = 0x50; t[13] = flags;
        return t;
    }
    public static byte[] UdpSeg(ushort sport, ushort dport, byte[] payload)
    {
        var u = new byte[8 + payload.Length];
        BinaryPrimitives.WriteUInt16BigEndian(u, sport); BinaryPrimitives.WriteUInt16BigEndian(u.AsSpan(2), dport);
        BinaryPrimitives.WriteUInt16BigEndian(u.AsSpan(4), (ushort)u.Length);
        payload.CopyTo(u, 8);
        return u;
    }
    public static byte[] Name(string n) { var l = new List<byte>(); foreach (var part in n.Split('.')) { l.Add((byte)part.Length); l.AddRange(System.Text.Encoding.ASCII.GetBytes(part)); } l.Add(0); return l.ToArray(); }
    public static byte[] DnsAnswer(string q, params (ushort Type, byte[] Data)[] answers)
    {
        var m = new List<byte> { 0x12, 0x34, 0x81, 0x80, 0, 1, 0, (byte)answers.Length, 0, 0, 0, 0 };
        m.AddRange(Name(q)); m.AddRange([0, 1, 0, 1]);
        foreach (var (type, data) in answers)
        {
            m.AddRange([0xC0, 0x0C, (byte)(type >> 8), (byte)type, 0, 1, 0, 0, 0, 60, (byte)(data.Length >> 8), (byte)data.Length]);
            m.AddRange(data);
        }
        return m.ToArray();
    }
    public static byte[] DnsQuery(string q)
    {
        var m = new List<byte> { 0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0 };
        m.AddRange(Name(q)); m.AddRange([0, 1, 0, 1]);
        return m.ToArray();
    }
}
