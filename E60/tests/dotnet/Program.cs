using Vsec;
using System.Diagnostics;
using System.Text.Json;
using var client=new Client();
List<double> ms=new();
for(int i=-1;i<int.Parse(args[0]);i++){
    long start=Stopwatch.GetTimestamp();
    var r=await client.WaitAndReceiveAsync(await client.RequestAsync("customer_contact","00000427",["naam","telefoon"]));
    var elapsed=Stopwatch.GetElapsedTime(start).TotalMilliseconds;
    if(r["data"]!["naam"]!.ToString()!="Test Customer 00000427" || r["data"]!["telefoon"]!.ToString()!="NO-CALL-00000427")throw new Exception();
    if(i>=0)ms.Add(elapsed);
}
var extra=await client.RequestAsync("customer_contact","00000427",["naam","iban"]);
if(extra["status"]!.ToString()!="denied"||client.Verify(extra["receipt"]!)["bytes"]!.GetValue<int>()!=0)throw new Exception();
Console.WriteLine(JsonSerializer.Serialize(new{ms,deny="denied",read=216}));
