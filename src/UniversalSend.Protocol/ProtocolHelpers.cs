using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace UniversalSend.Models.Protocol
{
    public static class ProtocolHelpers
    {
        private static readonly Dictionary<string, string> MimeTypes =
            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                { ".jpg", "image/jpeg" }, { ".jpeg", "image/jpeg" }, { ".png", "image/png" },
                { ".gif", "image/gif" }, { ".webp", "image/webp" }, { ".bmp", "image/bmp" },
                { ".heic", "image/heic" }, { ".svg", "image/svg+xml" },
                { ".mp4", "video/mp4" }, { ".m4v", "video/mp4" }, { ".mov", "video/quicktime" },
                { ".mkv", "video/x-matroska" }, { ".webm", "video/webm" }, { ".avi", "video/x-msvideo" },
                { ".mp3", "audio/mpeg" }, { ".wav", "audio/wav" }, { ".ogg", "audio/ogg" },
                { ".m4a", "audio/mp4" }, { ".flac", "audio/flac" },
                { ".pdf", "application/pdf" }, { ".txt", "text/plain" }, { ".md", "text/markdown" },
                { ".csv", "text/csv" }, { ".html", "text/html" }, { ".htm", "text/html" },
                { ".css", "text/css" }, { ".js", "text/javascript" }, { ".json", "application/json" },
                { ".xml", "application/xml" }, { ".zip", "application/zip" }, { ".7z", "application/x-7z-compressed" },
                { ".rar", "application/vnd.rar" }, { ".gz", "application/gzip" },
                { ".doc", "application/msword" },
                { ".docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document" },
                { ".xls", "application/vnd.ms-excel" },
                { ".xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet" },
                { ".ppt", "application/vnd.ms-powerpoint" },
                { ".pptx", "application/vnd.openxmlformats-officedocument.presentationml.presentation" },
                { ".exe", "application/vnd.microsoft.portable-executable" },
                { ".apk", "application/vnd.android.package-archive" },
            };

        public static string BuildQuery(IEnumerable<KeyValuePair<string, string>> parameters)
        {
            if (parameters == null)
                throw new ArgumentNullException(nameof(parameters));
            var builder = new StringBuilder();
            foreach (var pair in parameters)
            {
                if (pair.Value == null)
                    continue;
                if (builder.Length > 0)
                    builder.Append('&');
                builder.Append(Uri.EscapeDataString(pair.Key));
                builder.Append('=');
                builder.Append(Uri.EscapeDataString(pair.Value));
            }
            return builder.ToString();
        }

        public static string GetMimeType(string fileName)
        {
            var extension = string.IsNullOrEmpty(fileName) ? "" : Path.GetExtension(fileName);
            string mime;
            if (!string.IsNullOrEmpty(extension) && MimeTypes.TryGetValue(extension, out mime))
                return mime;
            return "application/octet-stream";
        }

        public static string SanitizeFileName(string name)
        {
            if (string.IsNullOrWhiteSpace(name))
                return "file";

            name = name.Replace('\\', '/');
            var slash = name.LastIndexOf('/');
            if (slash >= 0)
                name = name.Substring(slash + 1);

            var builder = new StringBuilder(name.Length);
            foreach (var c in name)
            {
                if (c < 0x20 || c == 0x7f)
                    continue;
                builder.Append(c == '<' || c == '>' || c == ':' || c == '"' || c == '/' ||
                               c == '\\' || c == '|' || c == '?' || c == '*' ? '_' : c);
            }

            var cleaned = builder.ToString().TrimEnd(' ', '.');
            if (cleaned.Length == 0 || cleaned == "." || cleaned == "..")
                return "file";

            var stem = cleaned.Split('.')[0];
            if (IsReservedDeviceName(stem))
                cleaned = "_" + cleaned;
            if (cleaned.Length > 180)
                cleaned = cleaned.Substring(0, 180).TrimEnd(' ', '.');
            return cleaned.Length == 0 ? "file" : cleaned;
        }

        public static string MakeUniqueFileName(string fileName, ISet<string> existingNames)
        {
            var safeName = SanitizeFileName(fileName);
            if (existingNames == null || !existingNames.Contains(safeName))
                return safeName;

            var extension = Path.GetExtension(safeName);
            var stem = extension.Length > 0 ? safeName.Substring(0, safeName.Length - extension.Length) : safeName;
            for (var index = 1; index < int.MaxValue; index++)
            {
                var candidate = stem + " (" + index + ")" + extension;
                if (!existingNames.Contains(candidate))
                    return candidate;
            }
            throw new InvalidOperationException("Unable to allocate a unique file name.");
        }

        private static bool IsReservedDeviceName(string stem)
        {
            var upper = stem.ToUpperInvariant();
            if (upper == "CON" || upper == "PRN" || upper == "AUX" || upper == "NUL")
                return true;
            if (upper.Length == 4 && (upper.StartsWith("COM") || upper.StartsWith("LPT")) &&
                upper[3] >= '1' && upper[3] <= '9')
                return true;
            return false;
        }
    }
}
