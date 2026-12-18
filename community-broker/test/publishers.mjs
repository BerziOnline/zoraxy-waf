// A publisher list of the right shape for tests of the community service,
// which checks the shape only (plugins check the root signature).
export const publishers=(keys,version=1)=>({list:{publishers:keys,schema:'waf-profile-publishers/v1',version},root_key:'root-1',signature:'A'.repeat(86)+'=='});
