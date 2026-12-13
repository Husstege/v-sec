// V-SEC by Emil Husstege. Windows .NET 8 batch writer and authenticated full readback.
using System.Security.Cryptography;
using System.Text;
using System.Diagnostics;
using System.Text.Json;
using System.Collections.Concurrent;

static class Scale
{
    const int Batch = 8192, Sealed = 1024, Plain = Sealed-5*28, Part = 1550000;
    static readonly int[] Width = {48,56,168,48,704};
    static readonly string[] Fields = {"openstaand_bedrag","iban","naam","telefoon","restricted"};
    static void Block(byte[] raw, byte[] disk, byte[] a, byte[] b, string store, int first, int end, bool encrypt)
    {
        Span<byte> left=stackalloc byte[32], right=stackalloc byte[32], key=stackalloc byte[32];
        Span<byte> zero=stackalloc byte[32];
        zero.Clear();
        for(int i=first;i<end;i++)
        {
            int p=(i-first)*Plain, d=(i-first)*Sealed;
            for(int j=0;j<5;j++)
            {
                var info=Encoding.UTF8.GetBytes($"vsec-e55-finance-sales-v1.1/{store}/{Fields[j]}/{i+1:D4}");
                HMACSHA256.HashData(a,info,left);
                HMACSHA256.HashData(b,info,right);
                for(int k=0;k<32;k++) left[k]^=right[k];
                HKDF.DeriveKey(HashAlgorithmName.SHA256,left,key,zero,info);
                using var aes=new AesGcm(key,16);
                var plain=raw.AsSpan(p,Width[j]-28);
                var slot=disk.AsSpan(d,Width[j]);
                if(encrypt) {
                    RandomNumberGenerator.Fill(slot[..12]);
                    aes.Encrypt(slot[..12],plain,slot[12..^16],slot[^16..],info);
                }
                else aes.Decrypt(slot[..12],slot[12..^16],slot[^16..],plain,info);
                p+=plain.Length;
                d+=slot.Length;
            }
        }
        CryptographicOperations.ZeroMemory(left);
        CryptographicOperations.ZeroMemory(right);
        CryptographicOperations.ZeroMemory(key);
    }
    static void Main(string[] args)
    {
        if(args[0]=="observe"){Observer.Run(args[1]);return;}
        var path=args[0];
        var store=args[1];
        var n=int.Parse(args[2]);
        using var input=Console.OpenStandardInput();
        var a=new byte[32]; var b=new byte[32];
        input.ReadExactly(a); input.ReadExactly(b);
        var hashes=new ConcurrentDictionary<int,byte[]>();
        var timer=Stopwatch.StartNew();
        var opt=new ParallelOptions {MaxDegreeOfParallelism=Math.Min(12,Environment.ProcessorCount)};
        var parts=new List<object>();
        var buffers=new ThreadLocal<(byte[] raw,byte[] disk)>(()=>(new byte[Batch*Plain],new byte[Batch*Sealed]),true);
        var gate=new object();
        var times=new List<double>();
        int verified=0;
        foreach(bool encrypt in new[]{true,false})
        {
            timer.Restart();
            for(int start=0;start<n;start+=Part)
            {
                string name=$"segment-{1+start/Part:D2}.vsec";
                int rows=Math.Min(Part,n-start);
                using var stream=new FileStream(Path.Combine(path,name),encrypt?FileMode.CreateNew:FileMode.Open,
                    encrypt?FileAccess.Write:FileAccess.Read,FileShare.None,1,FileOptions.RandomAccess);
                var handle=stream.SafeFileHandle;
                int next=0;
                Parallel.For(0,(rows+Batch-1)/Batch,opt,index=>{
                    var (raw,disk)=buffers.Value;
                    int pos=index*Batch, count;
                    if(encrypt){
                        lock(gate){
                            pos=next;
                            count=Math.Min(Batch,rows-pos);
                            next+=count;
                            input.ReadExactly(raw.AsSpan(0,count*Plain));
                        }
                        if(!hashes.TryAdd(pos+start,SHA256.HashData(raw.AsSpan(0,count*Plain))))throw new IOException("overlap");
                    }
                    else{
                        count=Math.Min(Batch,rows-pos);
                        int done=0;
                        while(done<count*Sealed){
                            int size=RandomAccess.Read(handle,disk.AsSpan(done,count*Sealed-done),(long)pos*Sealed+done);
                            if(size==0)throw new EndOfStreamException();
                            done+=size;
                        }
                    }
                    Block(raw,disk,a,b,store,start+pos,start+pos+count,encrypt);
                    if(encrypt)RandomAccess.Write(handle,disk.AsSpan(0,count*Sealed),(long)pos*Sealed);
                    else{
                        if(!hashes.TryRemove(start+pos,out var expected) ||
                           !CryptographicOperations.FixedTimeEquals(expected,SHA256.HashData(raw.AsSpan(0,count*Plain))))
                            throw new CryptographicException("batch readback");
                        Interlocked.Add(ref verified,count);
                    }
                });
                if(encrypt)stream.Flush(true);
                if(stream.Length!=(long)rows*Sealed)throw new IOException("segment length");
                if(!encrypt)parts.Add(new{name,rows,bytes=stream.Length});
                Console.Error.WriteLine($"{(encrypt?"Sealed":"Verified")} {start+rows:N0}/{n:N0} rows in {timer.Elapsed.TotalSeconds:F1} s");
            }
            if(encrypt && input.ReadByte()!=-1)throw new IOException("unexpected input");
            times.Add(timer.Elapsed.TotalSeconds);
        }
        foreach(var pair in buffers.Values)CryptographicOperations.ZeroMemory(pair.raw);
        buffers.Dispose();
        CryptographicOperations.ZeroMemory(a);
        CryptographicOperations.ZeroMemory(b);
        if(verified!=n || !hashes.IsEmpty)throw new CryptographicException("incomplete");
        Console.WriteLine(JsonSerializer.Serialize(new{verified,units=verified*5,active=verified*4,bytes=(long)verified*Sealed,
            parts,writeSeconds=times[0],readSeconds=times[1],workers=opt.MaxDegreeOfParallelism}));
    }
}
