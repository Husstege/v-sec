// Read a temporary byte copy, never invoke code from the copy.
using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text.Json;
static class Observer
{
    static int Hint(ReadOnlySpan<byte> b) =>
        (int)(unchecked(BinaryPrimitives.ReadUInt64LittleEndian(b)*11400714819323198485UL)>>48);
    public static void Run(string root)
    {
        var table=new List<(int length,byte[] hash)>[65536];
        using var args=JsonDocument.Parse(Console.ReadLine()!);
        foreach(var item in args.RootElement.EnumerateArray()){
            var key=item[0].GetInt32();
            (table[key]??=new()).Add((item[1].GetInt32(),Convert.FromHexString(item[2].GetString()!)));
        }
        long bytes=0;
        int hits=0,files=0;
        var buf=new byte[4*1024*1024+64];
        foreach(var file in Directory.EnumerateFiles(root,"*",SearchOption.AllDirectories)){
            using var input=File.OpenRead(file);
            files++;
            int carry=0;
            while(true){
                int n=input.Read(buf,carry,buf.Length-carry);
                int end=n+carry;
                bytes+=n;
                int stop=n==0?end-31:Math.Max(end-63,0);
                for(int i=0;i<stop;i++){
                    var choices=table[Hint(buf.AsSpan(i,8))];
                    if(choices==null) continue;
                    foreach(var (len,hash) in choices)
                        if(i+len<=end && SHA256.HashData(buf.AsSpan(i,len)).AsSpan().SequenceEqual(hash))hits++;
                }
                if(n==0)break;
                carry=end-stop;
                Buffer.BlockCopy(buf,stop,buf,0,carry);
            }
        }
        Console.WriteLine(JsonSerializer.Serialize(new{files,bytes,hits}));
    }
}
