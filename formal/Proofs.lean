import Delegation

set_option autoImplicit false

namespace DA

variable {e : Environment} {m : Interpretation} {s t : State} {c a : Chain}

theorem local_identity {d : Body} {bound : Nat} (h : Local e s d bound) :
    d.id = s.serial ∧ d.issuedAt = s.now := h.1

theorem local_time {d : Body} {bound : Nat} (h : Local e s d bound) :
    d.issuedAt < d.expiresAt ∧ d.expiresAt = expiry d bound := h.2.2.2.2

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

/-- A trace includes a Human root and strictly earlier, authorized parent edges. -/
inductive Trace (e : Environment) : Chain → Prop where
  | root {s d} : d.context.delegator = .human →
      Local e s d (d.issuedAt + d.ttl) → Trace e (.root d)
  | child {d p} : Trace e p → Edge p d → p.body.id < d.id → Trace e (.child d p)

theorem Certified.trace (h : Certified e c) : Trace e c := by
  induction h with
  | root human loc => exact .root human loc
  | child parent edge loc earlier ih => exact .child ih edge earlier

theorem inv01_trace (h : Reachable e m s) (hc : c ∈ s.records) : Trace e c :=
  (certified h c hc).trace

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
    ∃ pre : State, Within c.body.permissions (e.authority pre.now c.body.context.delegator) ∧
      Within c.body.permissions c.body.policy.scope := by
  obtain ⟨pre, bound, loc⟩ := (certified h c hc).local_witness
  exact ⟨pre, loc.2.1⟩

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

theorem issuance_witness (h : Reachable e m s) :
    ∀ c ∈ s.records, ∃ pre, Reachable e m pre ∧ IssueAllowed e m pre c := by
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
          · exact ⟨s, reach, allowed⟩
          · exact ih x old

theorem policy_witness (h : Reachable e m s) :
    ∀ p ∈ s.policies, ∃ pre, Reachable e m pre ∧ PolicyGranted e pre p := by
  induction h with
  | initial => simp
  | @next s t reach step ih =>
      cases step with
      | @policy p granted =>
          intro x hx
          rcases List.mem_cons.mp hx with rfl | old
          · exact ⟨s, reach, granted⟩
          · exact ih x old
      | approve ha => exact ih
      | revoke hr => exact ih
      | advance ht => exact ih
      | issue allowed => exact ih

theorem approval_witness (h : Reachable e m s) :
    ∀ a ∈ s.approvals, ∃ pre, Reachable e m pre ∧ ApprovalGranted e pre a := by
  induction h with
  | initial => simp
  | @next s t reach step ih =>
      cases step with
      | policy hp => exact ih
      | @approve a granted =>
          intro x hx
          rcases List.mem_cons.mp hx with rfl | old
          · exact ⟨s, reach, granted⟩
          · exact ih x old
      | revoke hr => exact ih
      | advance ht => exact ih
      | issue allowed => exact ih

theorem allowed_local (h : IssueAllowed e m s c) : Local e s c.body (parentLimit c) := by
  cases c with
  | root d => exact h.1.2
  | child d p => exact h.1.2.2

theorem inv04_approval (h : Reachable e m s) (hc : c ∈ s.records) :
    ∃ pre, Reachable e m pre ∧ evidenceOK e pre c.body ∧
      (∃ decision, Reachable e m decision ∧ PolicyGranted e decision c.body.policy) ∧
      (∀ a, c.body.approval = some a →
        ∃ decision, Reachable e m decision ∧ ApprovalGranted e decision a) := by
  obtain ⟨pre, reach, allowed⟩ := issuance_witness h c hc
  have ev := (allowed_local allowed).2.2.1
  refine ⟨pre, reach, ev, policy_witness reach _ ev.1.1, ?_⟩
  intro a ha
  have ok := ev.2.2.2.1
  unfold approvalOK at ok
  rw [ha] at ok
  cases hr : c.body.policy.rule with
  | preapproved => simp only [hr] at ok
  | individual =>
      simp only [hr] at ok
      exact approval_witness reach a ok.1.1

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

theorem inv05_no_issue_after_revocation {approval : Approval}
    (dep : approval ∈ requiredApprovals m c)
    (revoked : EvidenceRef.approval approval.id ∈ s.revoked) :
    ¬ IssueAllowed e m s c := by
  intro allowed
  exact (allowed.2 approval dep).2.1 revoked

/-- A revoked current Policy independently prevents either interpretation from issuing. -/
theorem revoked_policy_refused
    (revoked : EvidenceRef.policy c.body.policy.id ∈ s.revoked) :
    ¬ IssueAllowed e m s c := by
  intro allowed
  exact (allowed_local allowed).2.2.1.1.2.1 revoked

theorem fresh_record_id (h : Reachable e m s) (allowed : IssueAllowed e m s c) :
    ∀ old ∈ s.records, old.body.id ≠ c.body.id := by
  intro old ho eq
  have rank := record_rank h old ho
  have ident := allowed_identity allowed
  omega

end DA
