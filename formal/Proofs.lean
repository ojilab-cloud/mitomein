import Delegation

set_option autoImplicit false

namespace DA

variable {e : Environment} {m : Interpretation} {s t : State} {c a : Chain}

theorem local_identity {d : Body} {bound : Nat} (h : Local e s d bound) :
    d.id = s.serial ∧ d.issuedAt = s.now := h.1

theorem local_time {d : Body} {bound : Nat} (h : Local e s d bound) :
    d.issuedAt < d.expiresAt ∧ d.expiresAt = expiry d bound := h.2.2.2.2.1

theorem allowed_identity (h : IssueAllowed e m s c) : c.body.id = s.serial := by
  cases c with
  | root d => exact h.1.2.1.1
  | child d p => exact h.1.2.2.1.1

theorem records_preserved (h : Step e m s t) : ∀ c ∈ s.records, c ∈ t.records := by
  cases h <;> intro c hc <;> simp_all [issue]

theorem revocations_preserved (h : Step e m s t) :
    ∀ r ∈ s.revoked, r ∈ t.revoked := by
  cases h <;> intro r hr <;> simp_all [issue]

theorem record_rank (h : Reachable e m s) : ∀ c ∈ s.records, c.body.id < s.serial := by
  induction h with
  | initial => simp
  | @next s t reach step ih =>
      cases step with
      | policy hp => intro c hc; exact Nat.lt.step (ih c hc)
      | approve ha => intro c hc; exact Nat.lt.step (ih c hc)
      | revoke hr => intro c hc; exact Nat.lt.step (ih c hc)
      | advance ht => intro c hc; exact Nat.lt.step (ih c hc)
      | @issue c allowed =>
          intro x hx
          rcases List.mem_cons.mp hx with rfl | old
          · have hi := allowed_identity allowed
            simp only [issue]
            omega
          · exact Nat.lt.step (ih x old)

theorem certified (h : Reachable e m s) : ∀ c ∈ s.records, Certified e c := by
  induction h with
  | initial => simp
  | @next s t reach step ih =>
      cases step with
      | policy hp => exact ih
      | approve ha => exact ih
      | revoke hr => exact ih
      | advance ht => exact ih
      | @issue c allowed =>
          intro x hx
          rcases List.mem_cons.mp hx with rfl | old
          · cases x with
            | root d => exact .root allowed.1.1 allowed.1.2
            | child d p =>
                have rank := record_rank reach p allowed.1.1
                have ident := allowed_identity allowed
                exact .child (ih p allowed.1.1) allowed.1.2.1 allowed.1.2.2 (by
                  simp only [Chain.body] at ident
                  omega)
          · exact ih x old

/-- Every parent named by a recorded chain remains in the immutable record store. -/
theorem ancestors_recorded (h : Reachable e m s) :
    ∀ c ∈ s.records, ∀ a ∈ c.ancestors, a ∈ s.records := by
  induction h with
  | initial => simp
  | @next s t reach step ih =>
      cases step with
      | policy hp => exact ih
      | approve ha => exact ih
      | revoke hr => exact ih
      | advance ht => exact ih
      | @issue c allowed =>
          intro x hx a ha
          rcases List.mem_cons.mp hx with rfl | old
          · cases x with
            | root d => simp [Chain.ancestors] at ha
            | child d p =>
                rcases List.mem_cons.mp ha with rfl | tail
                · exact List.mem_cons_of_mem _ allowed.1.1
                · exact List.mem_cons_of_mem _ (ih p allowed.1.1 a tail)
          · exact List.mem_cons_of_mem _ (ih x old a ha)

theorem Certified.ancestor (h : Certified e c) (ha : a ∈ c.ancestors) : Certified e a := by
  induction h with
  | root human loc => simp [Chain.ancestors] at ha
  | @child s d p parent edge loc earlier ih =>
      rcases List.mem_cons.mp ha with rfl | tail
      · exact parent
      · exact ih tail

theorem Certified.permissions (h : Certified e c) :
    ∀ a ∈ c.ancestors, Within c.body.permissions a.body.permissions := by
  induction h with
  | root human loc => simp [Chain.ancestors]
  | @child s d p parent edge loc earlier ih =>
      intro a ha x hx
      rcases List.mem_cons.mp ha with rfl | tail
      · exact edge.2.2.1 x hx
      · exact ih a tail x (edge.2.2.1 x hx)

theorem inv02_no_amplification (h : Reachable e m s) (hc : c ∈ s.records)
    (ha : a ∈ c.ancestors) : Within c.body.permissions a.body.permissions :=
  (certified h c hc).permissions a ha

theorem Certified.local_witness (h : Certified e c) :
    ∃ pre bound, Local e pre c.body bound := by
  cases h with
  | root human loc => exact ⟨_, _, loc⟩
  | child parent edge loc earlier => exact ⟨_, _, loc⟩

theorem inv02_source_policy (h : Reachable e m s) (hc : c ∈ s.records) :
    Within c.body.permissions (e.authority c.body.issuedAt) ∧
    Within c.body.permissions c.body.policy.scope ∧
    ∀ approval, c.body.approval = some approval → Within c.body.permissions approval.scope := by
  obtain ⟨pre, bound, loc⟩ := (certified h c hc).local_witness
  refine ⟨?_, loc.2.1.2, ?_⟩
  · rw [(local_identity loc).2]
    exact loc.2.1.1
  · intro approval ha
    have ok := loc.2.2.1.2.2.2.1
    unfold approvalOK at ok
    rw [ha] at ok
    cases hr : c.body.policy.rule with
    | preapproved => simp only [hr] at ok
    | individual =>
        simp only [hr] at ok
        exact ok.2.2.1

theorem expiry_le_parent (d : Body) (bound : Nat) : expiry d bound ≤ bound :=
  Nat.min_le_right _ _

theorem Certified.nonempty (h : Certified e c) : c.body.issuedAt < c.body.expiresAt := by
  obtain ⟨pre, bound, loc⟩ := h.local_witness
  exact (local_time loc).1

theorem Certified.intervals (h : Certified e c) :
    ∀ a ∈ c.ancestors,
      a.body.issuedAt ≤ c.body.issuedAt ∧ c.body.expiresAt ≤ a.body.expiresAt := by
  induction h with
  | root human loc => simp [Chain.ancestors]
  | @child s d p parent edge loc earlier ih =>
      have deadline : d.expiresAt ≤ p.body.expiresAt := by
        rw [(local_time loc).2]
        exact expiry_le_parent d p.body.expiresAt
      intro a ha
      rcases List.mem_cons.mp ha with rfl | tail
      · exact ⟨edge.2.2.2, deadline⟩
      · have prev := ih a tail
        exact ⟨Nat.le_trans prev.1 edge.2.2.2, Nat.le_trans deadline prev.2⟩

theorem inv03_interval (h : Reachable e m s) (hc : c ∈ s.records) :
    c.body.issuedAt < c.body.expiresAt ∧
    ∀ a ∈ c.ancestors,
      a.body.issuedAt ≤ c.body.issuedAt ∧ c.body.expiresAt ≤ a.body.expiresAt :=
  ⟨(certified h c hc).nonempty, (certified h c hc).intervals⟩

def parentLimit : Chain → Nat
  | .root d => d.issuedAt + d.ttl
  | .child _ p => p.body.expiresAt

theorem inv03_exact_expiry (h : Reachable e m s) (hc : c ∈ s.records) :
    c.body.expiresAt = expiry c.body (parentLimit c) := by
  cases certified h c hc with
  | root human loc => exact (local_time loc).2
  | child parent edge loc earlier => exact (local_time loc).2

theorem steps_serial_time (h : Steps e m s t) : s.serial ≤ t.serial ∧ s.now ≤ t.now := by
  induction h with
  | refl => exact ⟨Nat.le_refl _, Nat.le_refl _⟩
  | @next t u path step ih =>
      cases step <;> simp_all [issue] <;> omega

theorem records_preserved_steps (h : Steps e m s t) :
    ∀ c ∈ s.records, c ∈ t.records := by
  induction h with
  | refl => exact fun _ hc => hc
  | next path step ih => exact fun c hc => records_preserved step c (ih c hc)

theorem revocations_preserved_steps (h : Steps e m s t) :
    ∀ r ∈ s.revoked, r ∈ t.revoked := by
  induction h with
  | refl => exact fun _ hr => hr
  | next path step ih => exact fun r hr => revocations_preserved step r (ih r hr)

theorem issuance_witness (h : Reachable e m s) :
    ∀ c ∈ s.records, ∃ pre, Reachable e m pre ∧ IssueAllowed e m pre c ∧
      Steps e m (issue pre c) s := by
  induction h with
  | initial => simp
  | @next s t reach step ih =>
      have carry : ∀ c ∈ s.records, ∃ pre, Reachable e m pre ∧ IssueAllowed e m pre c ∧
          Steps e m (issue pre c) t := by
        intro c hc
        obtain ⟨pre, hr, allowed, path⟩ := ih c hc
        exact ⟨pre, hr, allowed, .next path step⟩
      cases step with
      | policy hp => exact carry
      | approve ha => exact carry
      | revoke hr => exact carry
      | advance ht => exact carry
      | @issue c allowed =>
          intro x hx
          rcases List.mem_cons.mp hx with rfl | old
          · exact ⟨s, reach, allowed, .refl _⟩
          · exact carry x old

theorem policy_witness (h : Reachable e m s) :
    ∀ p ∈ s.policies, ∃ pre, Reachable e m pre ∧ PolicyGranted e pre p ∧
      Steps e m pre s ∧ pre.serial < s.serial := by
  induction h with
  | initial => simp
  | @next s t reach step ih =>
      have advanceSerial : s.serial < t.serial := by cases step <;> simp [issue]
      have carry : ∀ p ∈ s.policies, ∃ pre, Reachable e m pre ∧ PolicyGranted e pre p ∧
          Steps e m pre t ∧ pre.serial < t.serial := by
        intro p hp
        obtain ⟨pre, hr, granted, path, earlier⟩ := ih p hp
        exact ⟨pre, hr, granted, .next path step, Nat.lt_trans earlier advanceSerial⟩
      cases step with
      | @policy p granted =>
          intro x hx
          rcases List.mem_cons.mp hx with rfl | old
          · exact ⟨s, reach, granted, .next (.refl _) (.policy granted), advanceSerial⟩
          · exact carry x old
      | approve ha => exact carry
      | revoke hr => exact carry
      | advance ht => exact carry
      | issue allowed => exact carry

theorem approval_witness (h : Reachable e m s) :
    ∀ a ∈ s.approvals, ∃ pre, Reachable e m pre ∧ ApprovalGranted e pre a ∧
      Steps e m pre s ∧ pre.serial < s.serial := by
  induction h with
  | initial => simp
  | @next s t reach step ih =>
      have advanceSerial : s.serial < t.serial := by cases step <;> simp [issue]
      have carry : ∀ a ∈ s.approvals, ∃ pre, Reachable e m pre ∧ ApprovalGranted e pre a ∧
          Steps e m pre t ∧ pre.serial < t.serial := by
        intro a ha
        obtain ⟨pre, hr, granted, path, earlier⟩ := ih a ha
        exact ⟨pre, hr, granted, .next path step, Nat.lt_trans earlier advanceSerial⟩
      cases step with
      | policy hp => exact carry
      | @approve a granted =>
          intro x hx
          rcases List.mem_cons.mp hx with rfl | old
          · exact ⟨s, reach, granted, .next (.refl _) (.approve granted), advanceSerial⟩
          · exact carry x old
      | revoke hr => exact carry
      | advance ht => exact carry
      | issue allowed => exact carry

theorem allowed_local (h : IssueAllowed e m s c) : Local e s c.body (parentLimit c) := by
  cases c with
  | root d => exact h.1.2
  | child d p => exact h.1.2.2

/-- The issue event is on a path to final, after the exact confirmed evidence. -/
def Provenance (e : Environment) (m : Interpretation) (final : State) (c : Chain) : Prop :=
  ∃ pre, Reachable e m pre ∧ identityOK pre c.body ∧ IssueAllowed e m pre c ∧
    Steps e m (issue pre c) final ∧ evidenceOK e pre c.body ∧
    (∃ decision, Reachable e m decision ∧ PolicyGranted e decision c.body.policy ∧
      Steps e m decision pre ∧ decision.serial < pre.serial) ∧
    (∀ a, c.body.approval = some a → ∃ decision, Reachable e m decision ∧
      ApprovalGranted e decision a ∧ Steps e m decision pre ∧ decision.serial < pre.serial)

theorem inv04_approval (h : Reachable e m s) (hc : c ∈ s.records) : Provenance e m s c := by
  obtain ⟨pre, reach, allowed, path⟩ := issuance_witness h c hc
  have loc := allowed_local allowed
  have ev := loc.2.2.1
  refine ⟨pre, reach, loc.1, allowed, path, ev, policy_witness reach _ ev.1.1, ?_⟩
  intro a ha
  have ok := ev.2.2.2.1
  unfold approvalOK at ok
  rw [ha] at ok
  cases hr : c.body.policy.rule with
  | preapproved => simp only [hr] at ok
  | individual =>
      simp only [hr] at ok
      exact approval_witness reach a ok.1.1

/-- Every link is an actual issue in final's history; its evidence was confirmed earlier. -/
inductive Trace (e : Environment) (m : Interpretation) (final : State) : Chain → Prop where
  | root {d} : d.context.delegator = .human →
      Provenance e m final (.root d) → Trace e m final (.root d)
  | child {d p} : Trace e m final p → Provenance e m final (.child d p) →
      p ∈ final.records → Edge p d → p.body.id < d.id → Trace e m final (.child d p)

theorem trace_of_certified (h : Reachable e m s) (cert : Certified e c) :
    c ∈ s.records → Trace e m s c := by
  induction cert with
  | root human loc => exact fun hc => .root human (inv04_approval h hc)
  | @child pre d p parent edge loc earlier ih =>
      intro hc
      have hp : p ∈ s.records := ancestors_recorded h _ hc p (by simp [Chain.ancestors])
      exact .child (ih hp) (inv04_approval h hc) hp edge earlier

theorem inv01_trace (h : Reachable e m s) (hc : c ∈ s.records) :
    Trace e m s c ∧ ∀ a ∈ c.ancestors, a ∈ s.records :=
  ⟨trace_of_certified h (certified h c hc) hc, ancestors_recorded h c hc⟩

theorem inv03_ttl_bound (h : Reachable e m s) (hc : c ∈ s.records) :
    0 < c.body.ttl ∧ c.body.ttl ≤ e.maxTtl ∧
      c.body.expiresAt ≤ c.body.issuedAt + e.maxTtl ∧ c.body.permissions ≠ [] := by
  obtain ⟨pre, bound, loc⟩ := (certified h c hc).local_witness
  have limits := loc.2.2.2.2.2
  have firstBound : c.body.expiresAt ≤ c.body.issuedAt + c.body.ttl := by
    rw [(local_time loc).2]
    unfold expiry
    exact Nat.le_trans (Nat.min_le_left _ _) (Nat.le_trans (Nat.min_le_left _ _)
      (Nat.le_trans (Nat.min_le_left _ _) (Nat.min_le_left _ _)))
  have cap := limits.2.1
  exact ⟨limits.1, cap, by omega, limits.2.2⟩

theorem approval_dependencies_complete (c : Chain) (a : Approval) :
    a ∈ c.approvals ↔ a ∈ c.body.approval.toList ∨
      ∃ ancestor ∈ c.ancestors, a ∈ ancestor.body.approval.toList := by
  induction c with
  | root d => simp [Chain.approvals, Chain.body, Chain.ancestors]
  | child d p ih =>
      simp only [Chain.approvals, List.mem_append, ih, Chain.body, Chain.ancestors,
        List.mem_cons]
      constructor
      · intro h
        rcases h with own | par | ⟨a', mem, ha⟩
        · exact Or.inl own
        · exact Or.inr ⟨p, Or.inl rfl, par⟩
        · exact Or.inr ⟨a', Or.inr mem, ha⟩
      · intro h
        rcases h with own | ⟨a', mem, ha⟩
        · exact Or.inl own
        · rcases mem with rfl | mem
          · exact Or.inr (Or.inl ha)
          · exact Or.inr (Or.inr ⟨a', mem, ha⟩)

theorem refused_required_approval {approval : Approval}
    (dep : approval ∈ requiredApprovals m c)
    (revoked : EvidenceRef.approval approval.id ∈ s.revoked) :
    ¬ IssueAllowed e m s c := by
  intro allowed
  exact (allowed.2.1 approval dep).2.1 revoked

/-- Structural dependency is specified independently of the admission dependency list. -/
def DependsOn (c : Chain) (approval : Approval) : Prop :=
  approval ∈ c.body.approval.toList ∨
    ∃ ancestor ∈ c.ancestors, approval ∈ ancestor.body.approval.toList

theorem revoked_ancestor_refused {approval : Approval}
    (checksAncestors : m ≠ .localOnly) (dep : DependsOn c approval)
    (revoked : EvidenceRef.approval approval.id ∈ s.revoked) :
    ¬ IssueAllowed e m s c := by
  apply refused_required_approval _ revoked
  cases m with
  | localOnly => exact False.elim (checksAncestors rfl)
  | ancestorApprovals => exact (approval_dependencies_complete c approval).mpr dep
  | ancestorEvidence => exact (approval_dependencies_complete c approval).mpr dep

/-- After a revocation, no later new record depends on it, at any ancestor depth. -/
theorem inv05_no_issue_after_revocation {approval : Approval}
    (checksAncestors : m ≠ .localOnly) (path : Steps e m s t)
    (revoked : EvidenceRef.approval approval.id ∈ s.revoked) :
    ∀ c ∈ t.records, c ∉ s.records → ¬ DependsOn c approval := by
  induction path with
  | refl => intro c hc absent; exact False.elim (absent hc)
  | @next t u path step ih =>
      cases step with
      | policy hp => exact ih
      | approve ha => exact ih
      | revoke hr => exact ih
      | advance ht => exact ih
      | @issue new allowed =>
          intro c hc absent dep
          rcases List.mem_cons.mp hc with rfl | old
          · exact revoked_ancestor_refused checksAncestors dep
              (revocations_preserved_steps path _ revoked) allowed
          · exact ih c old absent dep

/-- A revoked current Policy independently prevents either interpretation from issuing. -/
theorem revoked_policy_refused
    (revoked : EvidenceRef.policy c.body.policy.id ∈ s.revoked) :
    ¬ IssueAllowed e m s c := by
  intro allowed
  exact (allowed_local allowed).2.2.1.1.2.1 revoked

def DependsOnPolicy (c : Chain) (policy : Policy) : Prop :=
  policy = c.body.policy ∨ ∃ ancestor ∈ c.ancestors, policy = ancestor.body.policy

theorem policy_dependencies_complete (c : Chain) (policy : Policy) :
    policy ∈ c.policies ↔ DependsOnPolicy c policy := by
  unfold DependsOnPolicy
  induction c with
  | root d => simp [Chain.policies, Chain.body, Chain.ancestors]
  | child d p ih =>
      simp only [Chain.policies, List.mem_cons, ih, Chain.body, Chain.ancestors]
      constructor
      · intro h
        rcases h with own | par | ⟨a', mem, ha⟩
        · exact Or.inl own
        · exact Or.inr ⟨p, Or.inl rfl, par⟩
        · exact Or.inr ⟨a', Or.inr mem, ha⟩
      · intro h
        rcases h with own | ⟨a', mem, ha⟩
        · exact Or.inl own
        · rcases mem with rfl | mem
          · exact Or.inr (Or.inl ha)
          · exact Or.inr (Or.inr ⟨a', mem, ha⟩)

theorem revoked_ancestor_policy_refused {policy : Policy}
    (dep : DependsOnPolicy c policy)
    (revoked : EvidenceRef.policy policy.id ∈ s.revoked) :
    ¬ IssueAllowed e .ancestorEvidence s c := by
  intro allowed
  have mem : policy ∈ requiredPolicies .ancestorEvidence c :=
    (policy_dependencies_complete c policy).mpr dep
  exact (allowed.2.2 policy mem).2.1 revoked

theorem inv05_policy_after_revocation {policy : Policy}
    (path : Steps e .ancestorEvidence s t)
    (revoked : EvidenceRef.policy policy.id ∈ s.revoked) :
    ∀ c ∈ t.records, c ∉ s.records → ¬ DependsOnPolicy c policy := by
  induction path with
  | refl => intro c hc absent; exact False.elim (absent hc)
  | @next t u path step ih =>
      cases step with
      | policy hp => exact ih
      | approve ha => exact ih
      | revoke hr => exact ih
      | advance ht => exact ih
      | @issue new allowed =>
          intro c hc absent dep
          rcases List.mem_cons.mp hc with rfl | old
          · exact revoked_ancestor_policy_refused dep
              (revocations_preserved_steps path _ revoked) allowed
          · exact ih c old absent dep

/-- The instance DA checks both kinds of evidence, even across multiple hops. -/
theorem inv05_ancestor_evidence (path : Steps e .ancestorEvidence s t)
    (hc : c ∈ t.records) (fresh : c ∉ s.records) :
    (∀ a, DependsOn c a → EvidenceRef.approval a.id ∉ s.revoked) ∧
    (∀ p, DependsOnPolicy c p → EvidenceRef.policy p.id ∉ s.revoked) := by
  constructor
  · intro a dep revoked
    exact inv05_no_issue_after_revocation (approval := a) (by decide) path revoked c hc fresh dep
  · intro p dep revoked
    exact inv05_policy_after_revocation (policy := p) path revoked c hc fresh dep

theorem fresh_record_id (h : Reachable e m s) (allowed : IssueAllowed e m s c) :
    ∀ old ∈ s.records, old.body.id ≠ c.body.id := by
  intro old ho eq
  have rank := record_rank h old ho
  have ident := allowed_identity allowed
  omega

theorem record_ids_distinct (h : Reachable e m s) :
    (s.records.map (fun c => c.body.id)).Nodup := by
  induction h with
  | initial => simp
  | @next s t reach step ih =>
      cases step with
      | policy hp => exact ih
      | approve ha => exact ih
      | revoke hr => exact ih
      | advance ht => exact ih
      | @issue c allowed =>
          simp only [issue, List.map_cons, List.nodup_cons]
          refine ⟨?_, ih⟩
          intro mem
          obtain ⟨old, ho, eq⟩ := List.mem_map.mp mem
          exact fresh_record_id reach allowed old ho eq

theorem policy_rank (h : Reachable e m s) (p : Policy) (hp : p ∈ s.policies) :
    p.id < s.serial := by
  obtain ⟨pre, hr, granted, path, earlier⟩ := policy_witness h p hp
  rw [granted.1]
  exact earlier

theorem approval_rank (h : Reachable e m s) (a : Approval) (ha : a ∈ s.approvals) :
    a.id < s.serial := by
  obtain ⟨pre, hr, granted, path, earlier⟩ := approval_witness h a ha
  rw [granted.1]
  exact earlier

theorem policy_ids_distinct (h : Reachable e m s) :
    (s.policies.map (fun p => p.id)).Nodup := by
  induction h with
  | initial => simp
  | @next s t reach step ih =>
      cases step with
      | @policy p granted =>
          simp only [List.map_cons, List.nodup_cons]
          refine ⟨?_, ih⟩
          intro mem
          obtain ⟨old, ho, eq⟩ := List.mem_map.mp mem
          have rank := policy_rank reach old ho
          have ident := granted.1
          omega
      | approve ha => exact ih
      | revoke hr => exact ih
      | advance ht => exact ih
      | issue allowed => exact ih

theorem approval_ids_distinct (h : Reachable e m s) :
    (s.approvals.map (fun a => a.id)).Nodup := by
  induction h with
  | initial => simp
  | @next s t reach step ih =>
      cases step with
      | policy hp => exact ih
      | @approve a granted =>
          simp only [List.map_cons, List.nodup_cons]
          refine ⟨?_, ih⟩
          intro mem
          obtain ⟨old, ho, eq⟩ := List.mem_map.mp mem
          have rank := approval_rank reach old ho
          have ident := granted.1
          omega
      | revoke hr => exact ih
      | advance ht => exact ih
      | issue allowed => exact ih

theorem origin_in_chain (c : Chain) : c.origin = c ∨ c.origin ∈ c.ancestors := by
  induction c with
  | root d => exact Or.inl rfl
  | child d p ih =>
      apply Or.inr
      simp only [Chain.origin, Chain.ancestors, List.mem_cons]
      exact ih

theorem inv02_origin_bound (h : Reachable e m s) (hc : c ∈ s.records) :
    Within c.body.permissions (e.authority c.origin.body.issuedAt) ∧
    Within c.body.permissions c.origin.body.policy.scope ∧
    ∀ approval, c.origin.body.approval = some approval →
      Within c.body.permissions approval.scope := by
  have originMem : c.origin ∈ s.records := by
    rcases origin_in_chain c with eq | ancestor
    · rw [eq]; exact hc
    · exact ancestors_recorded h c hc _ ancestor
  have subset : Within c.body.permissions c.origin.body.permissions := by
    rcases origin_in_chain c with eq | ancestor
    · rw [eq]; exact fun _ hx => hx
    · exact inv02_no_amplification h hc ancestor
  have caps := inv02_source_policy h originMem
  refine ⟨fun x hx => caps.1 x (subset x hx),
    fun x hx => caps.2.1 x (subset x hx), ?_⟩
  intro approval ha x hx
  exact caps.2.2 approval ha x (subset x hx)

theorem policies_preserved_steps (h : Steps e m s t) :
    ∀ p ∈ s.policies, p ∈ t.policies := by
  induction h with
  | refl => exact fun _ hp => hp
  | next path step ih =>
      cases step <;> intro p hp <;> simp_all [issue]

theorem approvals_preserved_steps (h : Steps e m s t) :
    ∀ a ∈ s.approvals, a ∈ t.approvals := by
  induction h with
  | refl => exact fun _ ha => ha
  | next path step ih =>
      cases step <;> intro a ha <;> simp_all [issue]

end DA
