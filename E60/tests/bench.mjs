import {VsecClient} from '../sdk/typescript/dist/index.js'
const client=new VsecClient()
const count=Number(process.argv[2])
const task={task:'customer_contact',record:'00000427',fields:['naam','telefoon']}
const rows=[]
for(let i=-1;i<count;i++){
 const start=performance.now()
 const r=await client.waitAndReceive(await client.request(task))
 const ms=performance.now()-start
 if(r.data.naam!=='Test Customer 00000427'||r.data.telefoon!=='NO-CALL-00000427')throw Error('wrong value')
 if(i>=0)rows.push(ms)
}
const extra=await client.request({...task,fields:['naam','iban']})
if(extra.status!=='denied'||client.verify(extra.receipt).bytes!==0) throw Error('mixed')
console.log(JSON.stringify({ms:rows,deny:extra.status,read:216}))
