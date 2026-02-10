namespace WinProcessProxy.Native;

internal static class NativeConstants
{
    // Process creation flags
    public const uint CREATE_SUSPENDED = 0x00000004;
    public const uint CREATE_NEW_CONSOLE = 0x00000010;
    public const uint CREATE_UNICODE_ENVIRONMENT = 0x00000400;

    // Job Object limit flags
    public const uint JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000;
    // NOTE: Do NOT set BREAKAWAY flags — child processes must inherit the Job automatically

    // Job Object info classes
    public const int JobObjectAssociateCompletionPortInformation = 7;
    public const int JobObjectExtendedLimitInformation = 9;

    // IOCP Job messages
    public const uint JOB_OBJECT_MSG_NEW_PROCESS = 6;
    public const uint JOB_OBJECT_MSG_EXIT_PROCESS = 7;
    public const uint JOB_OBJECT_MSG_ABNORMAL_EXIT_PROCESS = 8;

    // TCP/UDP table classes for GetExtendedTcpTable / GetExtendedUdpTable
    public const int TCP_TABLE_OWNER_PID_ALL = 5;
    public const int UDP_TABLE_OWNER_PID = 1;

    // Address family
    public const int AF_INET = 2;

    // GetQueuedCompletionStatus timeout
    public const uint INFINITE = 0xFFFFFFFF;

    // Invalid handle
    public static readonly IntPtr INVALID_HANDLE_VALUE = new(-1);

    // Error codes
    public const uint ERROR_INSUFFICIENT_BUFFER = 122;
    public const uint NO_ERROR = 0;
}
