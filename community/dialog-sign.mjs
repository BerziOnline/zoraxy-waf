// Signs a catalogue the way the maintainer does: one review package (written
// exactly as community-broker/tools/maintainer-package.mjs pack writes it) through
// catalogue-tool's dialog, answers on stdin, with a throwaway key folder and
// config. Returns the signed payload and the headers the community service
// serves it with. Used by the journey and the README screenshots.
import {spawnSync} from 'node:child_process';
import {mkdir,writeFile,readFile} from 'node:fs/promises';
import {join} from 'node:path';

export async function signViaDialog({bin,temp,publishers,rootId,key,items}) {
 const dir=join(temp,'keys');await mkdir(dir,{recursive:true,mode:0o700});
 const raw=key.publicKey.export({type:'spki',format:'der'}).subarray(-32).toString('base64');
 await writeFile(join(dir,'public-keys.txt'),`root key (id ${rootId}): ${raw}\n`,{mode:0o600});
 await writeFile(join(dir,'publisher-ed25519.pem'),key.privateKey.export({type:'pkcs8',format:'pem'}),{mode:0o600});
 const pkg=join(temp,'fixture-package.json');
 await writeFile(pkg,JSON.stringify({schema:'waf-review-package/v1',created:Math.floor(Date.now()/1000),publishers,published:null,items},null,1)+'\n');
 // Key folder, start a new catalogue, yes to every item, final yes.
 const answers=[dir,'y',...items.map(()=>'y'),'y'].join('\n')+'\n';
 const r=spawnSync(bin,[pkg],{input:answers,encoding:'utf8',env:{...process.env,XDG_CONFIG_HOME:join(temp,'config')}});
 if(r.status!==0)throw Error('catalogue-tool: '+r.stderr+r.stdout);
 const answer=JSON.parse(await readFile(join(temp,'fixture-package-signed.json'),'utf8'));
 if(!answer.catalogue)throw Error('no catalogue signed:\n'+r.stdout);
 return {payload:Buffer.from(answer.catalogue.payload),headers:{'X-WAF-Catalogue-Key':answer.catalogue.key_id,'X-WAF-Catalogue-Signature':answer.catalogue.signature},dialog:r.stdout};
}
