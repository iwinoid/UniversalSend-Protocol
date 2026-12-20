using Newtonsoft.Json;
using Newtonsoft.Json.Linq;
using UniversalSend.Models.Protocol;

namespace UniversalSend.Protocol.Tests;

public class V2DtoTests
{
    [Fact]
    public void Register_request_uses_exact_v2_camel_case_shape()
    {
        var dto = new RegisterRequestDto
        {
            Alias = "Nice Orange",
            Version = "2.2",
            DeviceModel = "Lumia",
            DeviceType = "mobile",
            Fingerprint = "fp",
            Port = 53317,
            Protocol = "http",
            Download = false,
        };

        var json = JsonConvert.SerializeObject(dto);
        var obj = JObject.Parse(json);

        Assert.Equal("Nice Orange", obj["alias"]!.Value<string>());
        Assert.Equal("2.2", obj["version"]!.Value<string>());
        Assert.Equal("Lumia", obj["deviceModel"]!.Value<string>());
        Assert.Equal("mobile", obj["deviceType"]!.Value<string>());
        Assert.Equal("fp", obj["fingerprint"]!.Value<string>());
        Assert.Equal(53317, obj["port"]!.Value<int>());
        Assert.Equal("http", obj["protocol"]!.Value<string>());
        Assert.False(obj["download"]!.Value<bool>());
        Assert.Null(obj["announce"]);
    }

    [Fact]
    public void Register_response_does_not_require_port_protocol_or_download()
    {
        const string json = """
        {"alias":"Secret Banana","version":"2.2","deviceModel":"Linux","deviceType":"fridge","fingerprint":"abc"}
        """;

        var dto = JsonConvert.DeserializeObject<DeviceInfoDto>(json);

        Assert.NotNull(dto);
        Assert.Equal("Secret Banana", dto!.Alias);
        Assert.Equal("2.2", dto.Version);
        Assert.Equal("Linux", dto.DeviceModel);
        Assert.Equal("fridge", dto.DeviceType);
        Assert.Equal("abc", dto.Fingerprint);
        Assert.False(dto.Download);
    }

    [Fact]
    public void Announcement_serializes_announce_true_and_download()
    {
        var dto = new AnnouncementDto
        {
            Alias = "Orange",
            DeviceType = "mobile",
            Fingerprint = "fp",
            Port = 53317,
            Protocol = "https",
            Download = true,
        };
        var obj = JObject.Parse(JsonConvert.SerializeObject(dto));
        Assert.True(obj["announce"]!.Value<bool>());
        Assert.True(obj["download"]!.Value<bool>());
        Assert.Equal("https", obj["protocol"]!.Value<string>());
        Assert.Equal("2.2", obj["version"]!.Value<string>());
    }

    [Fact]
    public void FileDto_omits_null_optional_fields_and_keeps_mime_type()
    {
        var dto = new FileDto
        {
            Id = "f1",
            FileName = "photo.jpg",
            Size = 324242,
            FileType = "image/jpeg",
        };
        var obj = JObject.Parse(JsonConvert.SerializeObject(dto));
        Assert.Equal("photo.jpg", obj["fileName"]!.Value<string>());
        Assert.Equal(324242L, obj["size"]!.Value<long>());
        Assert.Equal("image/jpeg", obj["fileType"]!.Value<string>());
        Assert.False(obj.ContainsKey("sha256"));
        Assert.False(obj.ContainsKey("preview"));
        Assert.False(obj.ContainsKey("metadata"));
    }

    [Fact]
    public void FileDto_roundtrips_checksum_preview_and_metadata()
    {
        var dto = new FileDto
        {
            Id = "f2",
            FileName = "note.txt",
            Size = 3,
            FileType = "text/plain",
            Sha256 = "abcd",
            Preview = "hello",
            Metadata = new FileMetadataDto { Modified = "2021-01-01T12:34:56Z", Accessed = "2021-01-02T00:00:00Z" },
        };
        var roundtrip = JsonConvert.DeserializeObject<FileDto>(JsonConvert.SerializeObject(dto));
        Assert.NotNull(roundtrip);
        Assert.Equal("abcd", roundtrip!.Sha256);
        Assert.Equal("hello", roundtrip.Preview);
        Assert.Equal("2021-01-01T12:34:56Z", roundtrip.Metadata!.Modified);
        Assert.Equal("2021-01-02T00:00:00Z", roundtrip.Metadata.Accessed);
    }

    [Fact]
    public void Prepare_upload_roundtrips_nested_session_response()
    {
        var request = new PrepareUploadRequestDto
        {
            Info = new RegisterRequestDto
            {
                Alias = "Sender",
                Fingerprint = "sfp",
                Port = 53317,
                Protocol = "http",
                Download = false,
            },
            Files = new Dictionary<string, FileDto>
            {
                ["id1"] = new FileDto { Id = "id1", FileName = "a.bin", Size = 1, FileType = "application/octet-stream" }
            },
        };
        var requestJson = JsonConvert.SerializeObject(request);
        var requestObj = JObject.Parse(requestJson);
        Assert.Equal("2.2", requestObj["info"]!["version"]!.Value<string>());
        Assert.Equal("a.bin", requestObj["files"]!["id1"]!["fileName"]!.Value<string>());
        var parsedRequest = JsonConvert.DeserializeObject<PrepareUploadRequestDto>(requestJson);
        Assert.Equal("id1", parsedRequest!.Files["id1"].Id);

        const string responseJson = """
        {"sessionId":"mySessionId","files":{"id1":"tok1","id2":"tok2"}}
        """;
        var response = JsonConvert.DeserializeObject<PrepareUploadResponseDto>(responseJson);
        Assert.Equal("mySessionId", response!.SessionId);
        Assert.Equal("tok1", response.Files["id1"]);
        Assert.Equal("tok2", response.Files["id2"]);
    }

    [Fact]
    public void Api_error_has_message_field()
    {
        var err = JsonConvert.DeserializeObject<ApiErrorDto>("""{"message":"PIN required"}""");
        Assert.Equal("PIN required", err!.Message);
    }
}
