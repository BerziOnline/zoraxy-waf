// Test-only entry; never imported by the production Worker bundle.
import {verifySignature} from '../src/catalogue.mjs';
export default {async fetch(r){
 if(new URL(r.url).pathname==='/ready')return new Response('ready');
 const {payload,key,signature,iterations}=await r.json();
 if(iterations!==1000)return new Response('bad iterations',{status:400});
 for(let i=0;i<iterations;i++)if(!await verifySignature(payload,key,signature))return new Response('invalid',{status:500});
 return new Response('verified');
}};
