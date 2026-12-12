# SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
# SPDX-License-Identifier: BSD-3-Clause

#requires -Version 7.2
param(
    [Parameter(Mandatory)][UInt32]$SourceProcessId,
    [Parameter(Mandatory)][UInt64]$SourceHandle,
    [Parameter(Mandatory)][UInt32]$ExpectedChildId,
    [Parameter(Mandatory)][string]$ExpectedImage,
    [Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$ExpectedSha256
)
$ErrorActionPreference = 'Stop'
$observer = [Diagnostics.Process]::GetCurrentProcess()
try {
    $imagePath = $observer.MainModule.FileName
    $imageHash = (Get-FileHash -LiteralPath $imagePath -Algorithm SHA256).Hash
    $scriptHash = (Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash
    [Console]::WriteLine("observer_pid={0}|creation_filetime={1}|image_path={2}|image_sha256={3}|script_sha256={4}", $observer.Id, $observer.StartTime.ToFileTimeUtc(), $imagePath, $imageHash, $scriptHash)
} finally {
    $observer.Dispose()
}
Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using System.IO;
using System.Security.Cryptography;
public static class H2HeldProcessTimes {
    [StructLayout(LayoutKind.Sequential)]
    private struct FileTime { public uint Low; public uint High; }
    [DllImport("kernel32.dll", SetLastError=true)]
    private static extern IntPtr OpenProcess(uint access, bool inherit, uint pid);
    [DllImport("kernel32.dll", SetLastError=true)]
    private static extern bool DuplicateHandle(IntPtr sourceProcess, IntPtr sourceHandle,
        IntPtr targetProcess, out IntPtr targetHandle, uint access, bool inherit, uint options);
    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll", SetLastError=true)]
    private static extern uint GetProcessId(IntPtr process);
    [DllImport("kernel32.dll", SetLastError=true)]
    private static extern bool GetProcessTimes(IntPtr process, out FileTime creation,
        out FileTime exit, out FileTime kernel, out FileTime user);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    private static extern bool QueryFullProcessImageName(IntPtr process, uint flags,
        StringBuilder name, ref uint length);
    [DllImport("kernel32.dll", SetLastError=true)]
    private static extern bool CloseHandle(IntPtr handle);
    [DllImport("kernel32.dll", SetLastError=true)]
    private static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);
    private static bool HasExited(IntPtr process) {
        uint wait = WaitForSingleObject(process, 0);
        if (wait == 0) return true;
        if (wait == 258) return false;
        if (wait == uint.MaxValue) throw new Win32Exception(Marshal.GetLastWin32Error());
        throw new InvalidOperationException("Unexpected process wait result: " + wait);
    }
    public static string Read(uint sourcePid, ulong sourceHandle, uint expectedPid,
        string expectedImage, string expectedHash) {
        IntPtr source = OpenProcess(0x0040, false, sourcePid);
        if (source == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
        IntPtr target = IntPtr.Zero;
        try {
            if (!DuplicateHandle(source, new IntPtr(unchecked((long)sourceHandle)),
                GetCurrentProcess(), out target, 0, false, 2))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            uint actualPid = GetProcessId(target);
            if (actualPid != expectedPid) throw new InvalidOperationException("Held handle PID mismatch");
            FileTime creation, exit, kernel, user;
            if (!GetProcessTimes(target, out creation, out exit, out kernel, out user))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            expectedImage = Path.GetFullPath(expectedImage);
            string image = expectedImage;
            string basis = "spawn-bound-exited-held-handle";
            bool exited = HasExited(target);
            if (!exited) {
                uint length = 32768;
                var path = new StringBuilder((int)length);
                if (QueryFullProcessImageName(target, 0, path, ref length)) {
                    image = path.ToString();
                    if (!String.Equals(image, expectedImage, StringComparison.OrdinalIgnoreCase))
                        throw new InvalidOperationException("Live held image path mismatch");
                    using (var algorithm = SHA256.Create())
                    using (var file = File.OpenRead(image)) {
                        string actualHash = BitConverter.ToString(algorithm.ComputeHash(file)).Replace("-", "");
                        if (!String.Equals(actualHash, expectedHash, StringComparison.OrdinalIgnoreCase))
                            throw new InvalidOperationException("Live held image hash mismatch");
                    }
                    basis = "live-image-query-and-file-hash";
                } else {
                    int imageQueryError = Marshal.GetLastWin32Error();
                    if (!HasExited(target)) throw new Win32Exception(imageQueryError);
                    exited = true;
                    basis = "spawn-bound-query-race-exited-held-handle";
                }
            }
            if (exited && !GetProcessTimes(target, out creation, out exit, out kernel, out user))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            ulong filetime = ((ulong)creation.High << 32) | creation.Low;
            ulong exitFiletime = ((ulong)exit.High << 32) | exit.Low;
            if (filetime == 0) throw new InvalidOperationException("Zero process creation time");
            if (exited && exitFiletime == 0) throw new InvalidOperationException("Exited held process has zero exit time");
            return "target_pid=" + actualPid + "|creation_filetime=" + filetime
                + "|exit_filetime=" + exitFiletime + "|image_identity_basis=" + basis
                + "|image_sha256=" + expectedHash + "|image_path=" + image;
        } finally {
            if (target != IntPtr.Zero) CloseHandle(target);
            CloseHandle(source);
        }
    }
}
'@
[Console]::WriteLine([H2HeldProcessTimes]::Read($SourceProcessId, $SourceHandle, $ExpectedChildId, $ExpectedImage, $ExpectedSha256))
