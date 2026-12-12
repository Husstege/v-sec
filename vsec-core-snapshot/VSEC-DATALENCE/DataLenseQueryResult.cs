namespace Vsec.Apps.DataLense;

internal sealed record DataLenseQueryResult(
    bool Allowed,
    string Role,
    string Question,
    string Intent,
    string Decision,
    string Answer,
    int ChunksActivated,
    long BlobBytesActivated,
    long PayloadBytes,
    long ElapsedMicroseconds,
    string ReaderStatus);
