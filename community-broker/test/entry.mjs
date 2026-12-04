// TEST ONLY. Not imported by the production Worker or Wrangler entry point.
// Miniflare 4 has no getDurableObjectStorage helper; fixtures access real SQLite
// through this subclass, bypassing the public Worker only in the local harness.
import worker, { Intake } from '../.dry-run/worker.js';
export default worker;
export class TestIntake extends Intake {
  async fetch(request) {
    if(new URL(request.url).pathname!=='/__fixture-storage')return super.fetch(request);
    const {op,key,value}=await request.json();
    if(op==='alarm'){await this.alarm();return Response.json(true);}
    return this.ctx.blockConcurrencyWhile(async()=>{
      if(op==='put'){await this.ctx.storage.put(key,value);return Response.json(true);}
      if(op==='get')return Response.json((await this.ctx.storage.get(key))??null);
      if(op==='seed-signals'){
       this.ctx.storage.sql.exec('CREATE TABLE IF NOT EXISTS daily_codes (fingerprint TEXT, day INTEGER, code TEXT, PRIMARY KEY(fingerprint,day,code))');
       for(let i=0;i<value.count;i++)this.ctx.storage.sql.exec('INSERT OR IGNORE INTO daily_codes VALUES (?,?,?)',key,value.day,String(i).padStart(64,'0'));
       return Response.json(true);
      }
      if(op==='signals')return Response.json([...this.ctx.storage.sql.exec('SELECT * FROM daily_codes')]);
      throw Error('test fixture operation');
    });
  }
}
