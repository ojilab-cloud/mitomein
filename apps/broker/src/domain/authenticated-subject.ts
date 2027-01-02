/** Facts an authentication adapter established for the current request. They identify
 * the applicant but never grant a permission. Self-reported values (RequestSubmission)
 * must not be copied into this type. */
export interface AuthenticatedSubject {
  /** Delegatee, no finer than the authentication method can guarantee. */
  readonly principal: string;
  readonly delegator: string;
  readonly binding: {
    /** Adapter that verified the registration. Registration IDs are only unique within it. */
    readonly method: string;
    /** Opaque reference to the registration. Knowing it proves nothing. */
    readonly id: string;
    /** Key whose possession was proven for this request. */
    readonly keyThumbprint: string;
    /** Deadline observed at authentication; expiry and revocation must be rechecked when used. */
    readonly validUntil: number;
  };
}

/** The same registration as currently recorded, read independently of the authentication
 * result so that revocation and re-registration are noticed before a decision. */
export interface CurrentRegistration extends AuthenticatedSubject {
  readonly active: boolean;
}
