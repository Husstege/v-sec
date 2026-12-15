import {VsecClient} from "../sdk/typescript/dist/index.js"
const client=new VsecClient()
const totals:Record<string,number>={}
for(let i=1;i<=10;i++){
  const r=await client.waitAndReceive(await client.request({
    task:"workshop_plan",record:String(i).padStart(8,"0"),fields:["code","days","workshop","capacity"]}))
  if(!r.data)throw Error(r.status)
  for(const day of r.data.days.split(" ")){
    const slot=r.data.workshop+" "+day
    totals[slot]=(totals[slot]||0)+Number(r.data.capacity)
  }
}
console.table(totals)
console.log("Extra field:",(await client.request({task:"workshop_plan",record:"00000001",fields:["days","naam"]})).status)
