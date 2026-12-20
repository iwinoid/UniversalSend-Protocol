using System;
using System.Collections.Generic;
using Newtonsoft.Json;

namespace UniversalSend.Models.Protocol
{
    /// <summary>Device information returned by v2/info and v2/register responses.</summary>
    public class DeviceInfoDto
    {
        [JsonProperty("alias")]
        public string Alias { get; set; } = "";

        [JsonProperty("version")]
        public string Version { get; set; } = ProtocolConstants.Version;

        [JsonProperty("deviceModel", NullValueHandling = NullValueHandling.Ignore)]
        public string DeviceModel { get; set; }

        [JsonProperty("deviceType", NullValueHandling = NullValueHandling.Ignore)]
        public string DeviceType { get; set; }

        [JsonProperty("fingerprint")]
        public string Fingerprint { get; set; } = "";

        [JsonProperty("download")]
        public bool Download { get; set; }
    }

    /// <summary>Body of POST /api/localsend/v2/register and info in prepare-upload.</summary>
    public class RegisterRequestDto : DeviceInfoDto
    {
        [JsonProperty("port")]
        public int Port { get; set; } = ProtocolConstants.DefaultPort;

        [JsonProperty("protocol")]
        public string Protocol { get; set; } = "http";
    }

    /// <summary>UDP discovery datagram; not sent to HTTP register.</summary>
    public class AnnouncementDto : RegisterRequestDto
    {
        [JsonProperty("announce")]
        public bool Announce { get; set; } = true;
    }

    public class FileMetadataDto
    {
        [JsonProperty("modified", NullValueHandling = NullValueHandling.Ignore)]
        public string Modified { get; set; }

        [JsonProperty("accessed", NullValueHandling = NullValueHandling.Ignore)]
        public string Accessed { get; set; }
    }

    public class FileDto
    {
        [JsonProperty("id")]
        public string Id { get; set; } = "";

        [JsonProperty("fileName")]
        public string FileName { get; set; } = "";

        [JsonProperty("size")]
        public long Size { get; set; }

        [JsonProperty("fileType")]
        public string FileType { get; set; } = "application/octet-stream";

        [JsonProperty("sha256", NullValueHandling = NullValueHandling.Ignore)]
        public string Sha256 { get; set; }

        [JsonProperty("preview", NullValueHandling = NullValueHandling.Ignore)]
        public string Preview { get; set; }

        [JsonProperty("metadata", NullValueHandling = NullValueHandling.Ignore)]
        public FileMetadataDto Metadata { get; set; }
    }

    public class PrepareUploadRequestDto
    {
        [JsonProperty("info")]
        public RegisterRequestDto Info { get; set; } = new RegisterRequestDto();

        [JsonProperty("files")]
        public Dictionary<string, FileDto> Files { get; set; } = new Dictionary<string, FileDto>();
    }

    public class PrepareUploadResponseDto
    {
        [JsonProperty("sessionId")]
        public string SessionId { get; set; } = "";

        [JsonProperty("files")]
        public Dictionary<string, string> Files { get; set; } = new Dictionary<string, string>();
    }

    public class PrepareDownloadResponseDto
    {
        [JsonProperty("info")]
        public DeviceInfoDto Info { get; set; }

        [JsonProperty("sessionId")]
        public string SessionId { get; set; } = "";

        [JsonProperty("files")]
        public Dictionary<string, FileDto> Files { get; set; } = new Dictionary<string, FileDto>();
    }

    public class ApiErrorDto
    {
        [JsonProperty("message")]
        public string Message { get; set; } = "";
    }

    public static class ProtocolJson
    {
        public static readonly JsonSerializerSettings Settings = new JsonSerializerSettings
        {
            NullValueHandling = NullValueHandling.Ignore,
            MissingMemberHandling = MissingMemberHandling.Ignore,
            DateParseHandling = DateParseHandling.None,
        };

        public static string Serialize(object value)
        {
            return JsonConvert.SerializeObject(value, Settings);
        }

        public static T Deserialize<T>(string json)
        {
            return JsonConvert.DeserializeObject<T>(json, Settings);
        }
    }
}
