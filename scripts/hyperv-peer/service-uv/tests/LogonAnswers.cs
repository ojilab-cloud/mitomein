using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;

// What one reading of fake-logon.c returns. The defaults describe a healthy interactive logon.
internal sealed class LogonAnswers
{
    [DllImport("fake")] private static extern void fake_answer(int reading, int slot, byte[] data, int length, int pointer, int ok);
    [DllImport("fake")] private static extern void fake_token(int reading, int slot, int sizeError, int written);

    public string Sid = "S-1-5-21-1-2-3-1001", LogonSid = "S-1-5-5-7-8";
    public int Elevation = 0, TokenSession = 2, Groups = 1, GroupFlags = unchecked((int)0xc0000007);
    public long Luid = 22, UserAttributes = 0, UserPointer = 16, LogonPointer = 24;
    public int Level = 1, Session = 2, State = 0, Flags = 1;
    public string User = "person", Domain = "machine";
    public long LogonTime = 100, Now = 200;
    public int Use = 1, NameLength = 6, DomainLength = 7;
    public string Name = "Person", Authority = "MACHINE";
    public readonly HashSet<int> Failed = new HashSet<int>();
    public readonly Dictionary<int, int> Lengths = new Dictionary<int, int>();

    public int Quirky = 0, SizeError = 122, Written = -1; // Quirky: the item they apply to.
    public byte SidRevision = 1, SidParts = 0; // Zero keeps the real count.

    private void Put(int reading, int slot, byte[] data, int pointer)
    {
        int length = Lengths.ContainsKey(slot) ? Lengths[slot] : data.Length;
        Array.Resize(ref data, Math.Max(length, data.Length));
        fake_answer(reading, slot, data, length, pointer, Failed.Contains(slot) ? 0 : 1);
    }

    private static byte[] Join(params byte[][] parts)
    {
        List<byte> all = new List<byte>();
        foreach (byte[] part in parts) all.AddRange(part);
        return all.ToArray();
    }

    private static byte[] I(int value) { return BitConverter.GetBytes(value); }
    private static byte[] L(long value) { return BitConverter.GetBytes(value); }
    private byte[] S(string value)
    {
        SecurityIdentifier sid = new SecurityIdentifier(value);
        byte[] bytes = new byte[sid.BinaryLength];
        sid.GetBinaryForm(bytes, 0);
        bytes[0] = SidRevision;
        if (SidParts != 0) bytes[1] = SidParts;
        return bytes;
    }

    private static byte[] W(string value, int capacity)
    {
        byte[] field = new byte[capacity * 2];
        Encoding.Unicode.GetBytes(value, 0, value.Length, field, 0);
        return field;
    }

    public void Install(int reading)
    {
        Put(reading, 20, I(Elevation), -1);
        Put(reading, 12, I(TokenSession), -1);
        Put(reading, 1, Join(L(UserPointer), L(UserAttributes), S(Sid)), 0);
        Put(reading, 10, Join(L(99), L(Luid), new byte[40]), -1);
        Put(reading, 28, Join(I(Groups), I(0), L(LogonPointer), I(GroupFlags), I(0), S(LogonSid)), 8);
        Put(reading, 30, Join(I(Level), I(0), I(Session), I(State), I(Flags), W("station", 33), W(User, 21), W(Domain, 18),
            new byte[4], L(LogonTime), new byte[24], L(Now)), -1);
        Put(reading, 31, Join(I(Use), I(NameLength), I(DomainLength), W(Name, 256), W(Authority, 256)), -1);
        if (Quirky != 0) fake_token(reading, Quirky, SizeError, Written);
    }
}
