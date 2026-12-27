import Examples
import Lean

set_option autoImplicit false

#print axioms DA.inv01_trace
#print axioms DA.inv02_no_amplification
#print axioms DA.inv02_source_policy
#print axioms DA.inv02_origin_bound
#print axioms DA.inv03_interval
#print axioms DA.inv03_exact_expiry
#print axioms DA.inv03_ttl_bound
#print axioms DA.inv04_approval
#print axioms DA.inv05_no_issue_after_revocation
#print axioms DA.approval_dependencies_complete
#print axioms DA.policy_dependencies_complete
#print axioms DA.inv05_policy_after_revocation
#print axioms DA.records_preserved
#print axioms DA.revocations_preserved
#print axioms DA.records_preserved_steps
#print axioms DA.revocations_preserved_steps
#print axioms DA.record_ids_distinct
#print axioms DA.policy_ids_distinct
#print axioms DA.approval_ids_distinct

open Lean Elab Command in
elab "#audit_da" : command => do
  let env ← getEnv
  let permitted : List Name := [``propext, ``Classical.choice, ``Quot.sound]
  let mut count := 0
  for (name, info) in env.constants.toList do
    if name.toString.startsWith "DA." && info.isTheorem then
      count := count + 1
      let axioms ← collectAxioms name
      logInfo m!"AUDIT {name}: {axioms}"
      for ax in axioms do
        unless ax ∈ permitted do
          throwError "Unapproved assumption {ax} in {name}"
  if count == 0 then
    throwError "No DA theorems audited"
  logInfo m!"Axiom audit passed: {count} DA theorems, including generated helper theorems."

#audit_da
