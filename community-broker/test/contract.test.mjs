import test from 'node:test';
import assert from 'node:assert/strict';
import { canonical, parseProposal, fingerprint, changeFor } from '../src/contract.mjs';
import { boundedText } from '../src/worker.mjs';

export const proposal = {
  schema: 'waf-profile-proposal/v2', service: 'mattermost', profile_version: 3,
  kind: 'exception', rules: [942100], target_class: 'sqli',
  argument: 'json.message', method: 'POST', path: '/api/v4/posts',
};
test('canonical proposal, stable fingerprint, exact change', async () => {
  const wire = canonical(proposal);
  assert.deepEqual(parseProposal(wire), proposal);
  assert.equal(await fingerprint(proposal), await fingerprint({...proposal}));
  assert.equal(changeFor(proposal).base_version, 3);
  assert.equal(changeFor(proposal).next_version, 4);
  assert.equal(changeFor(proposal).add_exception.path, proposal.path);
});
test('deny unknown, broad, private and unsupported structures', () => {
  for (const patch of [
    {host:'private.invalid'}, {body:'private'}, {service:'private.invalid'}, {argument:'json.customer.123'},
    {path:'/api/v4/posts/123'}, {path:'/*'}, {path:'/api/v4/posts?secret=1'},
    {argument:'json.*'}, {argument:''}, {target_class:'secret',rules:[]},
    {rules:[949110]}, {rules:[942999]}, {rules:[942100,942100]}, {rules:[942110]}, {rules:[942151,942100]},
    {target_class:'protocol'}, {kind:'method'}, {method:'TRACE'}, {profile_version:1.1},
    {profile_version:1000001}, {profile_version:null}, {Schema:proposal.schema},
  ]) assert.throws(() => parseProposal(canonical({...proposal,...patch})), JSON.stringify(patch));
  for (const wire of [' '+canonical(proposal), canonical(proposal)+'{}',
    canonical(proposal).replace('"kind":"exception"', '"kind":"exception","kind":"exception"'),
    'x'.repeat(2049)]) assert.throws(() => parseProposal(wire));
});
test('streaming byte limit, UTF-8 and read deadline are enforced without Content-Length', async () => {
  const enc=new TextEncoder();
  const stream=()=>new ReadableStream({start(c){c.enqueue(enc.encode('a'.repeat(1024)));c.enqueue(enc.encode('b'.repeat(1025)));c.close();}});
  await assert.rejects(boundedText(stream(),2048));
  await assert.rejects(boundedText(new ReadableStream({start(c){c.enqueue(new Uint8Array([0xff]));c.close();}}),2048));
  await assert.rejects(boundedText(new ReadableStream({pull(){return new Promise(()=>{});}}),2048,10));
});
test('whole request is exact read-only protocol only', () => {
  const p = {...proposal, service:'immich', method:'GET', path:'/api/server/version',argument:'',target_class:'protocol',rules:[920420]};
  assert.deepEqual(parseProposal(canonical(p)), p);
  assert.throws(() => parseProposal(canonical({...p,method:'POST'})));
});

// Go's encoder always escapes U+2028 and U+2029; the canonical bytes match it.
test('canonical escapes line and paragraph separators like the plugin', () => {
  assert.equal(canonical({a:'x\u2028y\u2029z'}), '{"a":"x\\u2028y\\u2029z"}');
  assert.equal(canonical({'k\u2028':1}), '{"k\\u2028":1}');
});
