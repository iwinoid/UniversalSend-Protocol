using System;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Threading.Tasks;
using UniversalSend.Models.Protocol;
using Xunit;

namespace UniversalSend.Protocol.Tests
{
    public class WebShareTests
    {
        private static WebShareItem TextItem(string id, string name, string text)
        {
            var bytes = Encoding.UTF8.GetBytes(text);
            return new WebShareItem
            {
                Id = id,
                FileName = name,
                Size = bytes.Length,
                FileType = "text/plain",
                OpenReadAsync = () => Task.FromResult<Stream>(new MemoryStream(bytes, false)),
            };
        }

        private static DeviceInfoDto LocalInfo()
        {
            return new DeviceInfoDto
            {
                Alias = "Test Device",
                Version = ProtocolConstants.Version,
                DeviceModel = "Test Model",
                DeviceType = "mobile",
                Fingerprint = "AABBCC",
                Download = false,
            };
        }

        [Fact]
        public async Task Prepare_download_and_download_stream_exact_file_bytes()
        {
            var large = new byte[150000];
            for (var i = 0; i < large.Length; i++)
                large[i] = (byte)(i % 251);
            var session = new WebShareSession(new[]
            {
                TextItem("text-1", "hello.txt", "hello world"),
                new WebShareItem
                {
                    Id = "large-1",
                    FileName = "中文 文件.bin",
                    Size = large.Length,
                    FileType = "application/octet-stream",
                    OpenReadAsync = () => Task.FromResult<Stream>(new MemoryStream(large, false)),
                },
            });
            var router = new WebShareHttpRouter(session, LocalInfo);
            using (var server = new HttpWireServer(router.HandleAsync, IPAddress.Loopback, 0))
            {
                server.Start();
                using (var client = new HttpClient { BaseAddress = new Uri("http://127.0.0.1:" + server.Port + "/") })
                {

                    var page = await client.GetAsync("/");
                    Assert.Equal(HttpStatusCode.OK, page.StatusCode);
                    Assert.Contains("text/html", page.Content.Headers.ContentType.MediaType);
                    Assert.Contains("prepare-download", await page.Content.ReadAsStringAsync());

                    var prepare = await client.PostAsync("/api/localsend/v2/prepare-download", null);
                    Assert.Equal(HttpStatusCode.OK, prepare.StatusCode);
                    var json = await prepare.Content.ReadAsStringAsync();
                    var dto = ProtocolJson.Deserialize<PrepareDownloadResponseDto>(json);
                    Assert.Equal(session.SessionId, dto.SessionId);
                    Assert.True(dto.Info.Download);
                    Assert.Equal("Test Device", dto.Info.Alias);
                    Assert.Equal(2, dto.Files.Count);
                    Assert.Equal("hello world".Length, dto.Files["text-1"].Size);
                    Assert.Equal("中文 文件.bin", dto.Files["large-1"].FileName);

                    var textResponse = await client.GetAsync(
                        "/api/localsend/v2/download?sessionId=" + session.SessionId + "&fileId=text-1");
                    Assert.Equal(HttpStatusCode.OK, textResponse.StatusCode);
                    Assert.Equal("hello world", await textResponse.Content.ReadAsStringAsync());
                    var disposition = textResponse.Content.Headers.GetValues("Content-Disposition").Single();
                    Assert.Contains("attachment", disposition);
                    Assert.Contains("filename*=UTF-8''hello.txt", disposition);

                    var largeResponse = await client.GetAsync(
                        "/api/localsend/v2/download?sessionId=" + session.SessionId + "&fileId=large-1");
                    Assert.Equal(HttpStatusCode.OK, largeResponse.StatusCode);
                    Assert.Equal(large.Length, largeResponse.Content.Headers.ContentLength);
                    Assert.Equal(large, await largeResponse.Content.ReadAsByteArrayAsync());
                    var unicodeDisposition = largeResponse.Content.Headers.GetValues("Content-Disposition").Single();
                    Assert.Contains("filename*=UTF-8''", unicodeDisposition);
                    Assert.Contains("filename=\"", unicodeDisposition);
                }
            }
        }

        [Fact]
        public async Task Web_share_rejects_invalid_requests_and_methods()
        {
            var session = new WebShareSession(new[] { TextItem("a", "a.txt", "a") });
            var router = new WebShareHttpRouter(session, LocalInfo);
            using (var server = new HttpWireServer(router.HandleAsync, IPAddress.Loopback, 0))
            {
                server.Start();
                using (var client = new HttpClient { BaseAddress = new Uri("http://127.0.0.1:" + server.Port + "/") })
                {

                    var info = await client.GetAsync("/api/localsend/v2/info");
                    Assert.Equal(HttpStatusCode.OK, info.StatusCode);
                    Assert.True(ProtocolJson.Deserialize<DeviceInfoDto>(await info.Content.ReadAsStringAsync()).Download);

                    var wrongMethod = await client.GetAsync("/api/localsend/v2/prepare-download");
                    Assert.Equal(HttpStatusCode.MethodNotAllowed, wrongMethod.StatusCode);

                    var missing = await client.GetAsync("/api/localsend/v2/download");
                    Assert.Equal(HttpStatusCode.BadRequest, missing.StatusCode);

                    var badSession = await client.GetAsync(
                        "/api/localsend/v2/download?sessionId=wrong&fileId=a");
                    Assert.Equal(HttpStatusCode.Forbidden, badSession.StatusCode);

                    var badFile = await client.GetAsync(
                        "/api/localsend/v2/download?sessionId=" + session.SessionId + "&fileId=missing");
                    Assert.Equal(HttpStatusCode.Forbidden, badFile.StatusCode);

                    var missingPage = await client.GetAsync("/missing");
                    Assert.Equal(HttpStatusCode.NotFound, missingPage.StatusCode);

                    var postDownload = await client.PostAsync(
                        "/api/localsend/v2/download?sessionId=" + session.SessionId + "&fileId=a", null);
                    Assert.Equal(HttpStatusCode.MethodNotAllowed, postDownload.StatusCode);
                }
            }
        }

        [Fact]
        public void Web_share_session_requires_unique_non_empty_files()
        {
            Assert.Throws<ArgumentException>(() => new WebShareSession(new WebShareItem[0]));
            var item = TextItem("same", "a.txt", "a");
            Assert.Throws<ArgumentException>(() => new WebShareSession(new[] { item, item }));
        }
    }
}
