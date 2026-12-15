using Vsec;
using var client=new Client();
var r=await client.WaitAndReceiveAsync(await client.RequestAsync("customer_finance","00000427",["openstaand_bedrag","iban"]));
Console.WriteLine(r["status"]);
Console.WriteLine(r["data"]);
Console.WriteLine(r["receipt"]?["signature"]);
var denied=await client.RequestAsync("customer_finance","00000427",["naam"]);
Console.WriteLine(denied["status"]);
