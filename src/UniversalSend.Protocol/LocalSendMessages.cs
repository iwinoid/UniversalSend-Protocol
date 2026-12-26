using System;
using System.Collections.Generic;
using System.Text;

namespace UniversalSend.Models.Protocol
{
    public static class LocalSendMessages
    {
        public const int MaxPreviewBytes = 16 * 1024;

        public static bool IsTextFileType(string fileType)
        {
            if (string.IsNullOrEmpty(fileType))
                return false;
            return string.Equals(fileType, "text", StringComparison.OrdinalIgnoreCase) ||
                   fileType.StartsWith("text/", StringComparison.OrdinalIgnoreCase);
        }

        public static string CreateMessagePreview(string text)
        {
            if (text == null)
                return null;
            return Encoding.UTF8.GetByteCount(text) <= MaxPreviewBytes ? text : null;
        }

        public static bool TryGetMessagePreview(IReadOnlyDictionary<string, FileDto> files, out string message)
        {
            message = null;
            if (files == null || files.Count != 1)
                return false;
            FileDto file = null;
            foreach (var value in files.Values)
            {
                file = value;
                break;
            }
            if (file == null || file.Preview == null || file.Size < 0 || file.Size > MaxPreviewBytes ||
                !IsTextFileType(file.FileType))
                return false;
            if (Encoding.UTF8.GetByteCount(file.Preview) > MaxPreviewBytes)
                return false;
            message = file.Preview;
            return true;
        }

        public static string CreateMessageLabel(string message)
        {
            if (string.IsNullOrEmpty(message))
                return "";
            var singleLine = message.Replace("\r\n", " ").Replace('\r', ' ').Replace('\n', ' ').Trim();
            if (singleLine.Length <= 80)
                return singleLine;
            var length = char.IsHighSurrogate(singleLine[79]) ? 79 : 80;
            return singleLine.Substring(0, length) + "…";
        }
    }
}
