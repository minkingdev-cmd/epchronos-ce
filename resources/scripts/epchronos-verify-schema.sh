#!/usr/bin/env bash
# epchronos-verify-schema.sh <ce-checkout>: checks that the hand-maintained registry schema additions (C2 tenant fields, C4 account issuer) are present and consistent.
# Run it after every upstream merge; see docs/schema-maintenance.md.
set -u; R=${1:?ce checkout}; P=$R/crates/registry/src/schema; rc=0
for k in ClaimTenant=1167 TenantBinding=1168; do
  n=${k%=*}; id=${k#*=}
  grep -q "^ *$n = $id," $P/properties.rs || { echo "MISSING enum $n=$id"; rc=1; }
  grep -q "$id => Some(Property::$n)" $P/properties_impl.rs || { echo "MISSING id map $id->$n"; rc=1; }
  c=$(grep -cE "= $id,\$" $P/properties.rs); [ "$c" = 1 ] || { echo "ID $id used $c times (collision)"; rc=1; }
done
grep -q '"claimTenant"' $P/properties_impl.rs || { echo "MISSING json key claimTenant"; rc=1; }
grep -q '"tenantBinding"' $P/properties_impl.rs || { echo "MISSING json key tenantBinding"; rc=1; }
max=$(grep -oE '= [0-9]+,$' $P/properties.rs | tr -dc '0-9\n' | sort -n | tail -1)
grep -q "const COUNT: usize = $((max+1));" $P/properties_impl.rs || { echo "Property COUNT != max id + 1 ($((max+1)))"; rc=1; }
# C4: UserAccount internal OIDC issuer (pickle field 15, optional-flag bit 4, no property id).
grep -q 'pub oidc_issuer: Option<String>,' $P/structs.rs || { echo "MISSING UserAccount.oidc_issuer"; rc=1; }
grep -q 'let oidc_issuer = if block.has(15) && block.flag(4)' $P/structs_impl.rs || { echo "MISSING oidc_issuer unpickle (field 15, flag 4)"; rc=1; }
c=$(grep -c 'oidc_issuer' $P/structs_impl.rs); [ "$c" -ge 5 ] || { echo "oidc_issuer pickle/unpickle/default incomplete ($c refs)"; rc=1; }
[ $rc = 0 ] && echo "schema patch OK (max id $max)"; exit $rc
