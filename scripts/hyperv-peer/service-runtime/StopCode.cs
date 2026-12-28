// Reported as the service-specific exit code. The customer bit keeps these values apart
// from the raw CNG statuses that share the same field.
internal static class StopCode
{
    public const uint None = 0;
    public const uint IdentityUnavailable = 0xE0980001;
    public const uint NotDedicatedAccount = 0xE0980002;
    public const uint ForbiddenGroup = 0xE0980003;
    public const uint ForbiddenPrivilege = 0xE0980004;
    public const uint ProviderNotObserved = 0xE0980011;
    public const uint ProviderPropertyInvalid = 0xE0980012;
    public const uint ProviderNotHardware = 0xE0980013;
    public const uint WorkerFaulted = 0xE0980021;
    public const uint StatusNotAccepted = 0xE0980022;
    public const uint Abandoned = 0xE0980023;
    public const uint RegistrationListenerUnavailable = 0xE0980031;
    public const uint RegistrationSignerFailed = 0xE0980032;
}
