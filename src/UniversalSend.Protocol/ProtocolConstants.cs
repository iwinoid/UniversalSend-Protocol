namespace UniversalSend.Models.Protocol
{
    /// <summary>Stable LocalSend wire constants implemented by this app.</summary>
    public static class ProtocolConstants
    {
        public const string Version = "2.2";
        public const int DefaultPort = 53317;
        public const string MulticastAddress = "224.0.0.167";
        public const int MulticastPort = 53317;
        public const string ApiPrefix = "/api/localsend/v2/";
    }
}
