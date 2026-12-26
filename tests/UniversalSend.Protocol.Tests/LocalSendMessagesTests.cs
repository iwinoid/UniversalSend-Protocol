using System.Collections.Generic;
using System.Text;
using UniversalSend.Models.Protocol;

namespace UniversalSend.Protocol.Tests;

public class LocalSendMessagesTests
{
    private static FileDto Text(string preview, long size = -1, string fileType = "text/plain", string id = "f1")
    {
        return new FileDto
        {
            Id = id,
            FileName = id + ".txt",
            Size = size < 0 ? (preview == null ? 0 : Encoding.UTF8.GetByteCount(preview)) : size,
            FileType = fileType,
            Preview = preview,
        };
    }

    private static Dictionary<string, FileDto> Files(params FileDto[] files)
    {
        var result = new Dictionary<string, FileDto>();
        foreach (var file in files)
            result[file.Id] = file;
        return result;
    }

    [Fact]
    public void Single_text_file_with_preview_is_a_message()
    {
        Assert.True(LocalSendMessages.TryGetMessagePreview(Files(Text("hello")), out var message));
        Assert.Equal("hello", message);
    }

    [Fact]
    public void Empty_preview_is_a_message()
    {
        Assert.True(LocalSendMessages.TryGetMessagePreview(Files(Text("")), out var message));
        Assert.Equal("", message);
    }

    [Fact]
    public void Missing_preview_is_a_file()
    {
        Assert.False(LocalSendMessages.TryGetMessagePreview(Files(Text(null)), out _));
    }

    [Fact]
    public void Multiple_files_are_not_a_message()
    {
        var files = Files(Text("hello", id: "f1"), Text("world", id: "f2"));
        Assert.False(LocalSendMessages.TryGetMessagePreview(files, out _));
    }

    [Fact]
    public void Non_text_file_with_preview_is_not_a_message()
    {
        Assert.False(LocalSendMessages.TryGetMessagePreview(Files(Text("hello", fileType: "application/octet-stream")), out _));
        Assert.False(LocalSendMessages.TryGetMessagePreview(Files(Text("hello", fileType: "image/png")), out _));
        Assert.False(LocalSendMessages.TryGetMessagePreview(Files(Text("hello", fileType: "textual/plain")), out _));
    }

    [Fact]
    public void Legacy_text_enum_and_text_mime_are_text_types()
    {
        Assert.True(LocalSendMessages.IsTextFileType("text/plain"));
        Assert.True(LocalSendMessages.IsTextFileType("text/markdown"));
        Assert.True(LocalSendMessages.IsTextFileType("TEXT/PLAIN"));
        Assert.True(LocalSendMessages.IsTextFileType("text"));
        Assert.False(LocalSendMessages.IsTextFileType("application/json"));
        Assert.False(LocalSendMessages.IsTextFileType(null));
    }

    [Fact]
    public void Declared_size_above_preview_limit_is_not_a_message()
    {
        var file = Text("hello", size: LocalSendMessages.MaxPreviewBytes + 1);
        Assert.False(LocalSendMessages.TryGetMessagePreview(Files(file), out _));
    }

    [Fact]
    public void Preview_above_byte_limit_is_not_a_message()
    {
        var preview = new string('é', LocalSendMessages.MaxPreviewBytes / 2 + 1);
        var file = new FileDto
        {
            Id = "f1",
            FileName = "f1.txt",
            Size = 10,
            FileType = "text/plain",
            Preview = preview,
        };
        Assert.False(LocalSendMessages.TryGetMessagePreview(Files(file), out _));
    }

    [Fact]
    public void CreateMessagePreview_allows_limit_and_rejects_larger_text()
    {
        var atLimit = new string('a', LocalSendMessages.MaxPreviewBytes);
        Assert.Equal(atLimit, LocalSendMessages.CreateMessagePreview(atLimit));
        Assert.Null(LocalSendMessages.CreateMessagePreview(atLimit + "a"));
        Assert.Null(LocalSendMessages.CreateMessagePreview(null));
        Assert.Equal("", LocalSendMessages.CreateMessagePreview(""));
    }

    [Fact]
    public void CreateMessageLabel_collapses_newlines_and_truncates()
    {
        Assert.Equal("hello world", LocalSendMessages.CreateMessageLabel("hello\r\nworld"));
        Assert.Equal("", LocalSendMessages.CreateMessageLabel(null));
        var longMessage = new string('a', 100);
        Assert.Equal(new string('a', 80) + "…", LocalSendMessages.CreateMessageLabel(longMessage));
    }
}
