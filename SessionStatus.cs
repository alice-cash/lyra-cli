internal sealed class SessionStatus(string sessionId)
{
    private readonly object gate = new();
    private string? timestamp;
    private bool checkpointError;

    public void SetTimestamp(string value)
    {
        lock (gate)
        {
            timestamp = value;
            checkpointError = false;
        }
    }

    public void SetCheckpointError()
    {
        lock (gate) checkpointError = true;
    }

    public string Text
    {
        get
        {
            lock (gate)
                return Messages.SessionStatus(checkpointError ? Messages.StatusCheckpointError : Messages.StatusRecording,
                    sessionId, timestamp ?? Messages.StatusWaiting);
        }
    }
}
