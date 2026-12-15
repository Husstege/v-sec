using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using System.Collections.Concurrent;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.X509;
namespace Vsec;
public sealed class Client : IDisposable {
    readonly HttpClient http;
    readonly JsonNode cfg;
    readonly ConcurrentDictionary<string, JsonNode> pending = new();
    static byte[] Hex(string s)=>Convert.FromHexString(s);
    static string Hash(byte[] value)=>Convert.ToHexString(SHA256.HashData(value)).ToLowerInvariant();
    static byte[] Utf(string s)=>Encoding.UTF8.GetBytes(s);
    static void Check(bool ok){if(!ok) throw new CryptographicException("Inconsistent delivery");}
    public Client(string? profile=null,int? port=null) {
        cfg=JsonNode.Parse(File.ReadAllText(profile??Environment.GetEnvironmentVariable("VSEC_PROFILE")!))!;
        port??=int.Parse(Environment.GetEnvironmentVariable("VSEC_PORT")??"8760");
        http=new HttpClient(new HttpClientHandler{UseProxy=false,AllowAutoRedirect=false}){
            BaseAddress=new Uri($"http://127.0.0.1:{port}/v1/"),Timeout=TimeSpan.FromSeconds(310)};
        http.DefaultRequestHeaders.Authorization=new("Bearer",cfg["token"]!.ToString());
    }
    async Task<JsonNode> Call(string path,object? body=null){
        using var r=body==null?await http.GetAsync(path):await http.PostAsJsonAsync(path,body);
        r.EnsureSuccessStatusCode();
        return JsonNode.Parse(await r.Content.ReadAsStringAsync())!;
    }
    public Task<JsonNode> HealthAsync()=>Call("health");
    public async Task<JsonNode> RequestAsync(string task,string record,string[] fields){
        var input=new JsonObject{["task"]=task,["record"]=record,["fields"]=JsonNode.Parse(System.Text.Json.JsonSerializer.Serialize(fields))};
        var r=await Call("requests",input);
        if(r["status"]!.ToString() is "authorized" or "pending_approval")pending[r["id"]!.ToString()]=input;
        return r;
    }
    public Task<JsonNode> StatusAsync(string id)=>Call($"requests/{id}");
    public Task<JsonNode> CancelAsync(string id)=>Call($"requests/{id}/cancel",new {});
    public async Task<JsonNode> ReceiptAsync(string id)=>Verify(await Call($"receipts/{id}"));
    public JsonNode Verify(JsonNode proof){
        var signer=new Ed25519Signer();
        signer.Init(false,new Ed25519PublicKeyParameters(Hex(cfg["issuer"]!.ToString()),0));
        var body=proof["body"]!.ToString();
        var msg=Utf("E60/v1/"+body);
        signer.BlockUpdate(msg,0,msg.Length);
        Check(signer.VerifySignature(Hex(proof["signature"]!.ToString())));
        var t=JsonNode.Parse(body)!;
        foreach(var k in new[]{"recipient","owner","store"})Check(JsonNode.DeepEquals(t[k],cfg[k]));
        return t;
    }
    static byte[] Open(byte[] key,string info,byte[] nonce,byte[] data,byte[] ad){
        using var aes=new AesGcm(HKDF.DeriveKey(HashAlgorithmName.SHA256,key,32,null,Utf(info)),16);
        byte[] raw=new byte[data.Length-16];
        aes.Decrypt(nonce,data[..^16],data[^16..],raw,ad);
        return raw;
    }
    public async Task<JsonNode> ReceiveAsync(string id){
        var r=await Call($"requests/{id}/receive",new {});
        if(r["status"]!.ToString()!="delivered")return r;
        var t=Verify(r["receipt"]!);
        var text=r["envelope"]!.ToString();
        Check(t["id"]!.ToString()==id && r["id"]!.ToString()==id && t["status"]!.ToString()=="delivered" && Hash(Utf(text))==t["delivery"]!.ToString());
        Check(pending.TryRemove(id,out var want));
        foreach(var k in new[]{"task","record","fields"})Check(JsonNode.DeepEquals(want![k],t[k]));
        var sk=new X25519PrivateKeyParameters(Hex(cfg["private"]!.ToString()),0);
        Check(Hash(SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(sk.GeneratePublicKey()).GetEncoded())==cfg["recipient"]!.ToString());
        var reply=JsonNode.Parse(text)!;
        var output=new JsonObject();
        foreach(var item in t["fields"]!.AsArray()){
            var f=item!.ToString();
            byte[] key=new byte[32];
            foreach(string role in new[]{"A","B"}){
                var env=reply["parts"]![role]![f]!;
                byte[] Read(string k)=>Hex(env[k]!.ToString());
                var ad=JsonNode.Parse(Read("ad"))!;
                Check(ad[0]!.ToString()==role && ad[2]!.ToString()==f && JsonNode.DeepEquals(ad[1],reply["task"]));
                byte[] shared=new byte[32];
                sk.GenerateSecret(new X25519PublicKeyParameters(Read("eph"),0),shared,0);
                var part=Open(shared,"vsec-release",Read("nonce"),Read("ct"),Read("ad"));
                Check(part.Length==32);
                for(int i=0;i<32;i++) key[i]^=part[i];
            }
            var name="vsec-e55-finance-sales-v1.1/"+t["store"]+"/"+f+"/"+int.Parse(t["record"]!.ToString()).ToString("D4");
            var b=Hex(reply["blocks"]![f]!.ToString());
            var raw=Open(key,name,b[..12],b[12..],Utf(name));
            int n=System.Buffers.Binary.BinaryPrimitives.ReadUInt16LittleEndian(raw);
            Check(n>0 && n<=raw.Length-2 && raw[(2+n)..].All(x=>x==0));
            output[f]=Encoding.UTF8.GetString(raw,2,n);
        }
        r["data"]=output;
        return r;
    }
    public async Task<JsonNode> WaitAndReceiveAsync(JsonNode r,int seconds=300){
        var end=DateTime.UtcNow.AddSeconds(seconds);
        var id=r["id"]!.ToString();
        while(r["status"]!.ToString()=="pending_approval"){
            if(DateTime.UtcNow>=end)throw new TimeoutException();
            await Task.Delay(250);
            r=await StatusAsync(id);
        }
        return r["status"]!.ToString()=="authorized"?await ReceiveAsync(id):r;
    }
    public void Dispose()=>http.Dispose();
}
