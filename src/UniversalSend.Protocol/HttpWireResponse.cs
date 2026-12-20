using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace UniversalSend.Models.Protocol
{
    public sealed class HttpWireResponse
    {
        public int StatusCode { get; set; }
        public string ContentType { get; set; }
        public byte[] Body { get; set; }
        public Func<Stream> StreamFactory { get; set; }
        public long ContentLength { get; set; }
        public IDictionary<string, string> Headers { get; } =
            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        public static HttpWireResponse Json(int statusCode, object value)
        {
            return new HttpWireResponse
            {
                StatusCode = statusCode,
                ContentType = "application/json; charset=utf-8",
                Body = Encoding.UTF8.GetBytes(ProtocolJson.Serialize(value)),
            };
        }

        public static HttpWireResponse Empty(int statusCode)
        {
            return new HttpWireResponse { StatusCode = statusCode, Body = Array.Empty<byte>() };
        }

        public static HttpWireResponse Error(int statusCode, string message)
        {
            return Json(statusCode, new ApiErrorDto { Message = message ?? "" });
        }

        internal string GetReasonPhrase()
        {
            switch (StatusCode)
            {
                case 100: return "Continue";
                case 200: return "OK";
                case 201: return "Created";
                case 204: return "No Content";
                case 400: return "Bad Request";
                case 401: return "Unauthorized";
                case 403: return "Forbidden";
                case 404: return "Not Found";
                case 405: return "Method Not Allowed";
                case 409: return "Conflict";
                case 413: return "Payload Too Large";
                case 414: return "URI Too Long";
                case 417: return "Expectation Failed";
                case 422: return "Unprocessable Entity";
                case 429: return "Too Many Requests";
                case 431: return "Request Header Fields Too Large";
                case 500: return "Internal Server Error";
                case 501: return "Not Implemented";
                default: return "Status";
            }
        }
    }
}
