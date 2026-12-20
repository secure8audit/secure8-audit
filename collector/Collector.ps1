<#
        .SYNOPSIS
        Performs an Essential Eight Assessment on the current computer

        .DESCRIPTION
        The Australian Signals Directorate (ASD) has developed prioritised mitigation strategies, in the form of the Strategies to Mitigate Cyber Security Incidents,
        to help organisations protect themselves against various cyber threats. The most effective of these mitigation strategies are the Essential Eight.
        This tool aids in the assessment and evidence gathering to determine the effectiveness of mitigating measures against the Essential Eight controls.

        .PARAMETER Directory
        Specifies the starting directory and all sub-directories to be scanned.
        Default values include temporary directories, user profiles, and system temp directories.

        .PARAMETER Controls
        Specifies the types of controls to apply during the scan. Comma delimited.
        Default values include AppCtl,Macro alises AC, RM, AH respectively
        AppCtl = Application Control
        Macro = Restrict Microsoft Office Macros
        AppHard = User Application Hardening

        .PARAMETER Tags
        Specifies some tags to save in the .ML1 file.

        .PARAMETER EICAR
        Includes the EICAR test file in the scan. 
        Performs an EICAR test otherwise effectiveness is relied on just the registry keys. (Restrict Microsoft Office Macros)

        # .PARAMETER SkipArtifacts
        # Do not Includes the artifacts (intrusive and non-intrusive) in the scan and result .ML1 file.

        # .PARAMETER Save
        # Specifies the name of the output file.

        .PARAMETER Server
        User defined as server

        .PARAMETER Workstation
        User defined as workstation

        .PARAMETER InternetFacing
        User defined as InternetFacing

        .PARAMETER ZipFiles
        Add Artifacts to Zip File

        .PARAMETER UserMode
        User defined as UserMode
        
        .PARAMETER InsightVM
        User defined as InsightVM

        .PARAMETER RunTrustCenterCapture
        Capture Trust Center Artifact Non-interactive mode

        .PARAMETER LocalDirectory
        Evaluates directory data like AD / EntraID locally.

        .PARAMETER Log
        If specified, a log file will be created in the current path.
        The log will contain relevant information to assist in debugging and troubleshooting.
        Both the file and the console will output information regarding the function's execution.

        .PARAMETER LogPath
        Specifies the path where the log file will be saved.
        If not provided, the log will be created in the current working directory.
        If a custom path is provided, the log will be saved to that location.

        .INPUTS
        None. You can't pipe objects to this script.

        .OUTPUTS
        Returns an .ML1 file that contains the results of the scan.
        
        .EXAMPLE
        PS> Collector.ps1 -Directory 'C:\Program Files,C:\Temp' -Controls AppCtl

        .EXAMPLE
        PS> Collector.ps1 -Controls AppCtl  -Save C:\Temp

        .EXAMPLE
        PS> Collector.ps1 Controls AppCtl,Macro,AppHard,PatchOS -EICAR 

        .EXAMPLE
        PS> Collector.ps1 -Controls AppCtl,Macro  -Save C:\Temp

        .NOTES
        Copyright (C) SecurE8 PTY LTD.
        SecurE8 is free and open-source software released under the MIT License.
        https://secure8audit.com.au/terms-of-service-agreement/

#>

[CmdletBinding()]
param (
    [Parameter(Mandatory = $false)]
    [Alias("Path")]
    [string[]]$Directory = @($env:TMP, $env:TEMP, $env:USERPROFILE, "$env:SystemRoot\Temp"),
    [string]$Tags,
    [Parameter(Mandatory = $false)]
    [ValidateScript({ 
            $notValidControl = @($_ -split ',' | Where-Object { Write-Verbose "Validating $_"; @("AppCtl", "Macro", "AppHard", "PatchOS", "PatchApp", "ResAdmin", "AC", "RM", "AH", "PO", "PA", "RA") -notcontains $_ } | ForEach-Object { $_ })
            if ($notValidControl.Count -eq 0) {
                return $true
            }throw "'$notValidControl'" + " is not a valid control"
        })]
    [string[]]$Controls = @("AppCtl", "Macro", "AppHard", "PatchOS", "PatchApp", "ResAdmin", "AC", "RM", "AH", "PO", "PA", "RA"),
    [switch]$EICAR,
    # [switch]$SkipArtifacts,
    [switch]$ZipFiles,
    [switch]$Server,
    [switch]$Workstation,
    [Alias("OnlineService")]
    [switch]$InternetFacing,
    [switch]$UserMode,
    [string]$ConfigMgr,
    [string]$InsightVM,
    [switch]$RunTrustCenterCapture,
    [string]$Save,
    [switch]$ML2,
    [switch]$AcceptEULA,
    [string]$DaysWait = -1,
    [switch]$LocalDirectory,
    [switch]$Log,
    [string]$LogPath,
    [string]$LogSeverity = "Debug"
)


$intResult = 0
[int]::TryParse($DaysWait, [ref]$intResult) | Out-Null
$global:DaysToWait = $intResult
$global:logPathFile = $LogPath
$global:GlobalBoundParameters = $PSBoundParameters #global parameters
$Global:ScriptPath = $PSCommandPath
$Global:UseSecurE8Utils = $true

#logger functions
function Set-Logging {
    [CmdletBinding()]
    param(
        [ValidateSet('None', 'Error', 'Warning', 'Info', 'Verbose', 'Debug', 'Trace')]
        [string]$LogLevel,

        [ValidateSet('Error', 'Warning', 'Info', 'Verbose', 'Debug', 'Trace')]
        [string[]]$ForceLevel,

        [switch]$EnableFileLog,

        [hashtable]$ColorMap
    )

    # Assign globals
    $Global:LogLevel = $LogLevel
    $Global:ForceLogLevels = $ForceLevel
    $Global:EnableFileLogging = $EnableFileLog.IsPresent
    $Global:ReadOnlyMode = $false
    $Global:LastDashboardRefreshTime = Get-Date    

    # Determine log file name if enabled
    if ($Global:EnableFileLogging) {
        $scriptName = (Split-Path -Leaf $PSCommandPath)
        if (-not $scriptName) { $scriptName = "PowerShellSession" }
        $timestamp = (Get-Date).ToString("yyyy-MM-dd-HH.mm.ss")
        # $Global:LogFile = Join-Path (Get-Location) "$($scriptName)-$timestamp.log"
        $Global:LogFile = Join-Path ($PSScriptRoot) "$($scriptName).log"
        if (![string]::IsNullOrEmpty($global:logPathFile)) {
            $Global:LogFile = $global:logPathFile
        }
        Write-Host "[Logging] File logging enabled at $($Global:LogFile)" -ForegroundColor Yellow
        if ($UserMode.IsPresent) {
            try {
                # [System.IO.File]::Delete($Global:LogFile)
            }
            catch {
            }
        }
    }
    else {
        $Global:LogFile = $null
    }

    # Default colors
    $defaultColors = @{
        'Error'   = @{ForegroundColor = 'Red'; BackgroundColor = $null }
        'Warning' = @{ForegroundColor = 'Yellow'; BackgroundColor = $null }
        'Info'    = @{ForegroundColor = 'Blue'; BackgroundColor = $null }
        'Verbose' = @{ForegroundColor = 'Black'; BackgroundColor = 'Yellow' }
        'Debug'   = @{ForegroundColor = 'DarkGray'; BackgroundColor = $null }
        'Trace'   = @{ForegroundColor = 'White'; BackgroundColor = $null }
    }

    # Merge defaults with provided colors
    $Global:LogColorMap = @{}
    foreach ($level in $defaultColors.Keys) {
        $Global:LogColorMap[$level] = @{}
        foreach ($key in @('ForegroundColor', 'BackgroundColor')) {
            if ($ColorMap -and $ColorMap.ContainsKey($level) -and $ColorMap[$level].ContainsKey($key)) {
                $Global:LogColorMap[$level][$key] = $ColorMap[$level][$key]
            }
            else {
                $Global:LogColorMap[$level][$key] = $defaultColors[$level][$key]
            }
        }
    }

    Write-Host "[Logging] LogLevel=$LogLevel FileLog=$EnableFileLog ForceLevel=$($ForceLevel -join ', ')"
}

function Write-Log {
    param(
        [Parameter(Mandatory)]
        [string]$Message,

        [ValidateSet('Error', 'Warning', 'Info', 'Verbose', 'Debug', 'Trace')]
        [string]$Level = 'Info',
        [System.Management.Automation.InvocationInfo]$Invocation = $null
    )

    if ([string]::IsNullOrWhiteSpace($Message)) {
        # Either just skip
        return
        # or substitute a placeholder:
        # $Message = '<empty log message>'
    }

    if ($Global:LogLevel -eq 'None') { return }

    if (-not $Global:LogLevel -and (-not $Global:ForceLogLevels -or $Global:ForceLogLevels.Count -eq 0)) {
        return
    }

    $levels = @{
        'None'    = 0
        'Error'   = 1
        'Warning' = 2
        'Info'    = 3
        'Verbose' = 4
        'Debug'   = 5
        'Trace'   = 6
    }

    $shouldPrint = $false

    if ($Global:ForceLogLevels -and $Global:ForceLogLevels.Count -gt 0) {
        if ($Global:ForceLogLevels -contains $Level) {
            $shouldPrint = $true
        }
        else {
            return
        }
    }
    elseif ($levels[$Level] -le $levels[$Global:LogLevel]) {
        $shouldPrint = $true
    }

    if (-not $shouldPrint) { return }

    $timestamp = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")

    if (-not $Invocation) { $Invocation = $MyInvocation }

    $caller = if ($Invocation.ScriptName) {
        @{ ScriptName = (Split-Path -Leaf $Invocation.ScriptName); Line = $Invocation.ScriptLineNumber }
    }
    else {
        $frame = Get-PSCallStack | Select-Object -Skip 2 -First 1
        if ($frame) {
            @{ ScriptName = (Split-Path -Leaf $frame.ScriptName); Line = $frame.ScriptLineNumber }
        }
        else {
            @{ ScriptName = '<NoScript>'; Line = 0 }
        }
    }
    

    $linePadded = "{0:D5}" -f [int]$caller.Line
    $callerInfo = "$($caller.ScriptName):$linePadded"

    $logEntry = "[$timestamp][$callerInfo][$Level] $Message"

    $fg = $Global:LogColorMap[$Level]['ForegroundColor']
    $bg = $Global:LogColorMap[$Level]['BackgroundColor']

    if ($bg) {
        Write-Host $logEntry -ForegroundColor $fg -BackgroundColor $bg
    }
    else {
        Write-Host $logEntry -ForegroundColor $fg
    }

    if ($Global:EnableFileLogging -and $Global:LogFile) {
        try {
            Add-Content -Path $Global:LogFile -Value $logEntry
        }
        catch {
            Write-Host "[LoggingError] Could not write to log file: $($_.Exception.Message)" -ForegroundColor Red
        }
    }
}
function Log-Error { param($Message) Write-Log -Level 'Error'   -Message $Message -Invocation $MyInvocation }
function Log-Warning { param($Message) Write-Log -Level 'Warning' -Message $Message -Invocation $MyInvocation }
function Log-Info { param($Message) Write-Log -Level 'Info'    -Message $Message -Invocation $MyInvocation }
function Log-Verbose { param($Message) Write-Log -Level 'Verbose' -Message $Message -Invocation $MyInvocation }
function Log-Debug { param($Message) Write-Log -Level 'Debug'   -Message $Message -Invocation $MyInvocation }
function Log-Trace { param($Message) Write-Log -Level 'Trace'   -Message $Message -Invocation $MyInvocation }



#start logging
if ($Log.IsPresent) {
    Set-Logging -LogLevel $LogSeverity -EnableFileLog
    Log-Info "$($MyInvocation.MyCommand.Name) script started. - UserMode=$($UserMode.IsPresent)"
    if (!$UserMode.IsPresent) {
        Log-Info "First Execution without -UserMode. Script will be Relaunched with -UserMode Parameter"
    }
    Log-Info "IsAdmin = $(try{([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)}catch{$false})"
    Log-Info "Process Architecture: $(if([Environment]::Is64BitProcess){'x64'}else{'x86'})"
    if ([Environment]::UserInteractive) {
        Log-Info "Session is running in an interactive context."
    }
    else {
        Log-Info "Session is non-interactive (Service/SYSTEM context)."
    }
    $commandLine = (Get-CimInstance Win32_Process -Filter "ProcessId = $PID").CommandLine
    Log-Info "Process Command Line:`n$commandLine"
}


function RelaunchMeAsPS51 {
    param ()

    # Check if PowerShell is not running in version 5.1
    if ($PSVersionTable.PSVersion.Major -ne 5 -or $PSVersionTable.PSVersion.Minor -ne 1) {
        Log-Info "PowerShell version is not 5.1 - Need to relaunch."
        $argumentsForward = @()
        
        $global:GlobalBoundParameters.Keys | ForEach-Object {
            If ($global:GlobalBoundParameters[$_].GetType().Name -eq "SwitchParameter") {
                $argumentsForward += "-$_"
            }

            If ($global:GlobalBoundParameters[$_].GetType().Name -eq "String[]") {
                if ($_ -eq "Directory") {
                    $argumentsForward += "-$_"
                    foreach ($dir in $global:GlobalBoundParameters[$_]) {
                        $argumentsForward += "`"$($dir -replace '\\$', '')`""
                    }
                }
                else {
                    $argumentsForward += "-$_"
                    $argumentsForward += "`"$($global:GlobalBoundParameters[$_] -Join ",")`""
                }

            }

            If ($global:GlobalBoundParameters[$_].GetType().Name -eq "String") {
                $argumentsForward += "-$_"
                $argumentsForward += @("`"$($global:GlobalBoundParameters[$_])`"")
            }
        }
        
        $isHidden = $global:GlobalBoundParameters.ContainsKey('AcceptEULA')
        $arguments = @("-ExecutionPolicy", "Bypass", "-NoProfile", "-NoLogo", "-WindowStyle")
        
        if ($isHidden) {
            $arguments += @("Hidden")
        }
        else {
            $arguments += @("Normal")
            $arguments += @("-NoExit")
        }

        $arguments += @( "-File", "`"$Global:ScriptPath`"") + $argumentsForward

        Start-Process -FilePath "powershell.exe" -WindowStyle $(if ($isHidden) { "Hidden" }else { "Normal" }) -ArgumentList $arguments
        exit
    }
    else {
        Log-Info "PowerShell version is 5.1 - No need to relaunch."
    }
}



function Log-RunTime {
    if ($global:DaysToWait -eq -1) {
        Log-Debug "Default $global:DaysToWait days. Not logging run time."
        return
    }
    $jsonFile = "$PSScriptRoot\runtime.json"
    $runData = @{
        "LastRun" = (Get-Date).ToString("yyyy-MM-ddTHH:mm:ss")
    }
    $runData | ConvertTo-Json | Set-Content -Path $jsonFile
    Log-Debug "Run time logged at $($runData.LastRun)"
}


function Check-RunInterval {
    $jsonFile = "$PSScriptRoot\runtime.json"
    if ($global:DaysToWait -eq -1) {
        Log-Debug "Default $global:DaysToWait days. Force run."
        return $true
    }
    if (Test-Path $jsonFile) {
        try {
            $runData = Get-Content -Path $jsonFile -ErrorAction Stop | ConvertFrom-Json
        }
        catch {
        }
        
        $lastRun = [datetime]::Parse($runData.LastRun)
        $daysPassed = (New-TimeSpan -Start $lastRun -End (Get-Date)).Days
        if ($daysPassed -ge $global:DaysToWait) {
            Log-Debug "$global:DaysToWait or more days have passed since last run."
            return $true
        }
        else {
            Log-Debug "$daysPassed days have passed. Waiting for $global:DaysToWait days."
            return $false
        }
    }
    else {
        Log-Debug "No previous run found, logging current time."
        return $true
    }
}

if ($UserMode.IsPresent) {
    if (Check-RunInterval) {
        Log-Info "Performing the task because $global:DaysToWait days have passed."
        Log-RunTime
    }
    else {
        Log-Info "Task skipped. $global:DaysToWait days have not passed yet."
        exit
    }
}

function Initialize-SecurEUtils {

    function Base64StringCompressedToFile {
        param (
            [string]$FilePath,
            [string]$CompressedString
        )
                                        
        $bytes = [Convert]::FromBase64String($CompressedString)
        $ms = New-Object System.IO.MemoryStream
        $ms.Write($bytes, 0, $bytes.Length)
        [void]$ms.Seek(0, 0)
        $output = New-Object System.IO.MemoryStream
        $sw = New-Object System.IO.StreamReader(New-Object System.IO.Compression.DeflateStream($ms, [System.IO.Compression.CompressionMode]::Decompress))
        $sw.BaseStream.CopyTo($output)
        $bytesOut = $output.ToArray()
        Set-Content -Path $FilePath -Value $bytesOut -Encoding Byte
        $sw.Dispose()
        $output.Dispose()
        $ms.Dispose()
    }

    $SecurE8Utils = ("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" + 
        "aMfy2hPqXEVHTbQfFnyjc5QXddDcfr970yuXki0fSE/0HlQVrh25dQNf5ntnfCvPL+ah169pzJvdWt7Xdqi1omf5nLiXF1mDi0tZ" + 
        "7x+kj64pOLroQpfddssOBnxtb319ybTSDycjfx1Sk3iiy9agTcPLx9jSW0eyH07udes6q9M6+12aPltsrRVp5UeCo9xv5TRedft6" + 
        "ixZXF/Rp1ODdwDu66T130t2GrLmyqsZceN8r8V6nIoVrMxZ/+h6N8G9FzMMOvz0vetJj09qRw/KWeqYN8vDttc7Z12xRi+i3Y9xH" + 
        "gJepBi/TW38LCdq/dteAhqEPF264HvT7sZKC751M1TAjc58u9bchF3cw9/wkeam4g1yjlZf725Lojm1qY8YwxJEKXbl/I4kT4wDs" + 
        "0grk4nQp/j5XujRNrP8isdH9gZThb32LU6XGnw0o1CpxOPO2qq78ZxeXYIm/f/B/7+LyDx6k/SvvM2z2pW3R+bOdrz/a1rRqRlra" + 
        "3gHxJjOPd7WzujzJOmpjeFhVqe305efv9fU5ypX2FJ+e0KT54s6Zy2ersmuiAsxiBb7y881CnVdMPx5zMnTOtOFt+t30sVkwsNXt" + 
        "xReOXZ5/ZO3rW5WF9Mgdv5xZ5eXFZX/eJjrQ36tANOPp1kHXV3ksu3p4hWunZncndhk+ifu8hurfqE3Z7s+TLahVpRNmrNq0rXTX" + 
        "wevBBUWeHurckXf3P+7kcvKp6rHF0T5TsmYmer+tZC/92qCf2+1jC9b5PergOc85okXXQR/6SXvcDYsuaVpiw1eVXBzYdfdXi79b" + 
        "TN53c4r6kHnoyWb9Li5fOan9UeWCsEfua78di457I2F/yd7StMf+W+vXuk1/O+3a8d9mdtp/6LdfR+ieqE6knLk+WXIwYOQfqBIu" + 
        "TAGzPpVPear+M6On+6xWkscRx9Y6Wk7YYuWb4DV2e0HHqHefshOO//V19GzZ++TTi6fvm+BQNNLGLbNlr6Gr+dO2bejpNVy7PGb/" + 
        "CtsVM/acL4mdeffapUa79/rsaYhmjbUsnBm00HfbioYe7Kpl34K3N5gVPfbxmL7OH3sOKvl91/DbgjGNO3gdj2jYrd9GdcHYbdl7" + 
        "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" + 
        "Zecja7zdZu96/UlY0f9LWNlDxLL+eNXk1j13c6fgu0/z+Ye7r386+ZvH+oXLPfKOuWYMdZi78Y3VyiT7iLJe81IDzi7s+WKR2bGH" + 
        "c934y/Y9cG0lWNOOO7vmU14f5/TEETkD5xeqB268u3aZ5WvOQad3u5rcPTq/muUuqWa51O0ejn81yxpY5viM9P5femz9D56X96qJ" + 
        "o+QsNk3DKSmHU2J0Fszq3sek4CgYSkz8rXAQKPH3D5G08g/xD+wqaW98FALYkh05ybO33zjFTui2tMPlCN+WsgenJu2SP5ynomw3" + 
        "xCZus7veJ6J/x4tXwj61fhS3/Q3P/ifHpKfjieXx7ShLh6bWS0P7rj3hLn59PmbnXydu2XS9H7lW2fqvNUO7hyfGnHR0LbxT0ezo" + 
        "mQal1TVJMxeWzt0xNbR3m0zV6Ds9j7xZrX2pyEzINpfebNh+YOkp32NnHlyM/d2zVaXvvt/XW3Te/ljaKFOa1u7CjgWW3c7ZTqg4" + 
        "9kvHrlayLSttgjyXn7XbIbtYlhBvHjty0mD5tfU91b/mLTst6Xf/Q/d9S5r41ji57Dtw7NkQcaeX/hcEz48UvIm7zds+522P8htB" + 
        "D/xTlC47fh2auObIHrexDjULQidMvX7ic1XsVU31nGjvmO5q+aARkZ937VSd6WMT0ep4sxLvJi7RF6pyQntcvzr1t9YVmQu1Pnel" + 
        "rbuu+LPnuB3vXDKOj3HZ7rGn4682rL82X5uW4tN4e4D3xMCs3y5W/uoc77qi8Ny8BVTrgy/5c8LGtWl473jL/b6qgVrxp2UWZwUT" + 
        "9r6627uMO9Em69aQJR3GmLXmDxA2U7zact1pc2bH2DG92q9ca9HyfuyJg3Edzv4+r7NoTtVXqevDc6vGz26yvGDgmzHPNQsnynzm" + 
        "Lnu9vHr4s6kL957IiuB4Og+YYXrB47Z356lFE7rf2P5X4V3t8yYVcWuUNS6F+TNLW614Fvaq/7WU8JbHOl4oWvc1iOcT2O3zoA6f" + 
        "NaUtL/mud1cmZi+5E+/4xT27u1u/whbU5jGBQ6OXpC76ezVnVzdOL5dvW2LL9O8H/x8=")


    $Global:TempPathSecurE8Utils = "$env:Temp\SecurE8Utils.dll"
    try { Remove-Item $Global:TempPathSecurE8Utils -Force -ErrorAction Stop }catch {}
    if (!$Global:UseSecurE8Utils) {
        Log-Info "Initialize SecurEUtils skipped"
        return
    }
    
    if (![System.IO.File]::Exists($Global:TempPathSecurE8Utils)) {
        Log-Info "Extracting SecurE8Utils.dll to $Global:TempPathSecurE8Utils"
        Base64StringCompressedToFile -FilePath $Global:TempPathSecurE8Utils -CompressedString $SecurE8Utils
    }
    

    try {
        Add-Type -Path $Global:TempPathSecurE8Utils -ErrorAction Stop
        Log-Info "Initialized SecurEUtils"
    }
    catch {
        Log-Error "Failed Initialize SecurEUtils"
    }
    
}


#only required if is ran from PowerShell > 5.1
RelaunchMeAsPS51
Initialize-SecurEUtils

[Console]::BufferHeight = 5000
$global:Model = 'Deploy'
$global:PublicAppKey = 'IztqnIz4liLg1ZhqwlC7DrmKt2TpuNbNKM/5eYtzotGisW135S3WxFueVEyKV6c1MTUnmuQBcOriUHDKmndypg=='
$global:PrivateAppKey = 'haRW8eF0c-qPBZyfUlGyQBgbZPaliW-n3weGR4XreAiiUm4j7naiX4lY4hpvo0go9twkJuMQAPL5blcY1SWvtgXX'
$global:ExpiryDate = '2027-08-20'
$global:SecurE8Version = "1.80"
$global:IsSingleDevice = $false #generate a docx report of scanned device only
$global:ObjMetadata = $null
#check for url not whitelisted that affects ISM controls
$Global:ISMUrlAffected = $null
$Global:ISMUrlAffectedText = ""
$Global:ISMUrlAffectedTextConsole = ""
$Global:Last10UpdateHistoryChart = @()
$global:MacroTables = $null
$Global:ScriptPathRoot = $PSScriptRoot
$Global:TempPathRoot = $env:TEMP
$Global:IsUsingDefaultControls = (@($Controls).Count -eq 12)
$Global:Verbose = $PSBoundParameters.ContainsKey("Verbose")


function Write-VerboseInfo {
    [CmdletBinding()]
    param (
        [Parameter(ValueFromPipeline = $true)]
        $InputObject,
        [string]
        $ForegroundColor = "", #White
        [string]
        $BackgroundColor = "", #Black
        [string]
        $Title
    )
    process {
        if ($Global:Verbose -eq $false -and $Log.IsPresent -eq $false) {
            return
        }
        if ($Title -and (!$Log.IsPresent)) {
            $Title = "[$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")][INFO] $($Title)"
            Write-Host "$($Title.PadRight(100, " "))|"  -BackgroundColor Yellow -ForegroundColor Black
        }
        if (!$InputObject) {
            return
        } 
        


        # Process each item from the pipeline
        foreach ($item in $InputObject) {
            if ($Log.IsPresent) {
                Log-Debug $item
                continue
            }
            # Write output to console with specified foreground color
            if ([string]::IsNullOrEmpty($ForegroundColor) -and [string]::IsNullOrEmpty($BackgroundColor)) {
                Write-Host $item
                continue
            }
            if ([string]::IsNullOrEmpty($ForegroundColor) -and ![string]::IsNullOrEmpty($BackgroundColor)) {
                Write-Host $item -BackgroundColor $BackgroundColor
                continue
            }
            if (![string]::IsNullOrEmpty($ForegroundColor) -and [string]::IsNullOrEmpty($BackgroundColor)) {
                Write-Host $item -ForegroundColor $ForegroundColor
                continue
            }
            Write-Host $item -ForegroundColor $ForegroundColor -BackgroundColor $BackgroundColor
        }
    }
}


# ==========================================
# ENTRA ID HELPER FUNCTIONS
# ==========================================

function Get-DeviceIdentity {
    # Run the native Windows command to get join status
    $status = dsregcmd /status 2>$null
    
    $isAdJoined = ($status -match "DomainJoined\s+:\s+YES")
    $isEntraJoined = ($status -match "AzureAdJoined\s+:\s+YES")

    $context = "Workgroup"
    if ($isAdJoined) { $context = "ActiveDirectory" }
    elseif ($isEntraJoined) { $context = "EntraID" }

    return [PSCustomObject]@{
        Context        = $context
        IsDomainJoined = $isAdJoined
        IsEntraJoined  = $isEntraJoined
    }
}

function Get-EntraDataAsADObjects {
    param([string]$JsonPath)

    if (-not (Test-Path $JsonPath)) { return @() }
    
    try {
        $json = Get-Content $JsonPath -Raw -ErrorAction Stop | ConvertFrom-Json
    }
    catch {
        Write-Error "Failed to read EntraExport.json. File may be corrupt."
        return @()
    }

    $entraUsers = $json.Users
    $simulatedADUsers = @()

    foreach ($u in $entraUsers) {
        # MAP STATUS: 512 = Enabled, 514 = Disabled
        $fakeUAC = if ($u.accountEnabled) { 512 } else { 514 }

        # MAP GROUPS: Convert Simple Names to Fake DNs for Regex compatibility
        $fakeMemberOf = @()
        if ($u.MemberOf) {
            foreach ($group in $u.MemberOf) {
                $fakeMemberOf += "CN=$group,OU=CloudGroups,DC=Entra,DC=ID"
            }
        }

        # CREATE OBJECT: Mimic [ADSI] Result
        $obj = [PSCustomObject]@{
            name               = $u.displayName
            samaccountname     = $u.userPrincipalName 
            distinguishedname  = "CN=$($u.displayName),OU=Users,DC=Entra,DC=ID"
            useraccountcontrol = @($fakeUAC) 
            memberof           = $fakeMemberOf
            Licenses           = $u.Licenses 
        }
        $simulatedADUsers += $obj
    }
    return $simulatedADUsers
}
# ==========================================


function AddTypeForHiddenDesktop {
    param (
    )
    $source = @'
using System;
using System.Runtime.InteropServices;
using System.Text;
using System.Collections.Generic;


public class HiddenDesktopApp
{
    // SECURITY_ATTRIBUTES for handle inheritance.
    [StructLayout(LayoutKind.Sequential)]
    public class SECURITY_ATTRIBUTES
    {
        public int nLength = Marshal.SizeOf(typeof(SECURITY_ATTRIBUTES));
        public IntPtr lpSecurityDescriptor = IntPtr.Zero;
        public bool bInheritHandle = true;
    }


    // P/Invoke declarations
    [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Auto)]
    public static extern IntPtr CreateDesktop(string lpszDesktop, IntPtr lpszDevice, IntPtr pDevmode,
        int dwFlags, uint dwDesiredAccess, IntPtr lpsa);

    [DllImport("user32.dll", SetLastError = true)]
    public static extern bool CloseDesktop(IntPtr hDesktop);

    [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Auto)]
    public static extern IntPtr OpenWindowStation(string lpszWinSta, bool fInherit, uint dwDesiredAccess);

    [DllImport("user32.dll", SetLastError = true)]
    public static extern bool CloseWindowStation(IntPtr hWinSta);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Auto)]
    public static extern bool CreateProcess(
        string lpApplicationName,
        string lpCommandLine,
        IntPtr lpProcessAttributes,
        IntPtr lpThreadAttributes,
        bool bInheritHandles,
        uint dwCreationFlags,
        IntPtr lpEnvironment,
        string lpCurrentDirectory,
        [In] ref STARTUPINFO lpStartupInfo,
        out PROCESS_INFORMATION lpProcessInformation);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Auto)]
    public struct STARTUPINFO
    {
        public int cb;
        public string lpReserved;
        public string lpDesktop;  // Target desktop name.
        public string lpTitle;
        public int dwX;
        public int dwY;
        public int dwXSize;
        public int dwYSize;
        public int dwXCountChars;
        public int dwYCountChars;
        public int dwFillAttribute;
        public int dwFlags;
        public short wShowWindow;
        public short cbReserved2;
        public IntPtr lpReserved2;
        public IntPtr hStdInput;
        public IntPtr hStdOutput;
        public IntPtr hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct PROCESS_INFORMATION
    {
        public IntPtr hProcess;
        public IntPtr hThread;
        public int dwProcessId;
        public int dwThreadId;
    }

    public const uint DESKTOP_ALL_ACCESS = 0x000F01FF;
    public const uint DESKTOP_SWITCHDESKTOP = 0x0100;

    [DllImport("user32.dll", SetLastError = true)]
    public static extern bool SwitchDesktop(IntPtr hDesktop);

    [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Auto)]
    public static extern IntPtr OpenDesktop(string lpszDesktop, int dwFlags, bool fInherit, uint dwDesiredAccess);

    // Embedded desktop enumeration.
    public delegate bool DesktopEnumDelegate(IntPtr lpszDesktop, IntPtr lParam);
    [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Auto)]
    public static extern bool EnumDesktops(IntPtr hwinsta, DesktopEnumDelegate lpEnumFunc, IntPtr lParam);

    public static List<string> EnumerateDesktops()
    {
        List<string> desktops = new List<string>();
        DesktopEnumDelegate callback = delegate (IntPtr lpszDesktop, IntPtr lParam)
        {
            string name = Marshal.PtrToStringAuto(lpszDesktop);
            desktops.Add(name);
            return true;
        };

        IntPtr hwinsta = OpenWindowStation("winsta0", false, 0x0001);
        if (hwinsta == IntPtr.Zero)
            throw new Exception("Failed to open window station. Error: " + Marshal.GetLastWin32Error());
        if (!EnumDesktops(hwinsta, callback, IntPtr.Zero))
        {
            CloseWindowStation(hwinsta);
            throw new Exception("EnumDesktops failed. Error: " + Marshal.GetLastWin32Error());
        }
        CloseWindowStation(hwinsta);
        return desktops;
    }

    [DllImport("kernel32.dll")]
    public static extern uint GetCurrentThreadId();

    [DllImport("user32.dll")]
    public static extern IntPtr GetThreadDesktop(uint dwThreadId);

    [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Auto)]
    public static extern bool GetUserObjectInformation(IntPtr hObj, int nIndex, StringBuilder pvInfo, int nLength, out int lpnLengthNeeded);
    public const int UOI_NAME = 2;
    public static string GetCurrentDesktopName()
    {
        uint tid = GetCurrentThreadId();
        IntPtr hDesk = GetThreadDesktop(tid);
        if (hDesk == IntPtr.Zero)
            return "Unknown";
        int needed;
        GetUserObjectInformation(hDesk, UOI_NAME, null, 0, out needed);
        StringBuilder sb = new StringBuilder(needed);
        if (!GetUserObjectInformation(hDesk, UOI_NAME, sb, sb.Capacity, out needed))
            return "Unknown";
        return sb.ToString();
    }

    public static bool SwitchToDesktop(string desktopName)
    {
        IntPtr hDesk = OpenDesktop(desktopName, 0, false, DESKTOP_SWITCHDESKTOP);
        if (hDesk == IntPtr.Zero)
        {
            return false;
        }
        bool result = SwitchDesktop(hDesk);
        CloseDesktop(hDesk);
        return result;
    }

    public static bool CreateHiddenDesktop(string desktopName)
    {
        SECURITY_ATTRIBUTES sa = new SECURITY_ATTRIBUTES();
        IntPtr pSa = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(SECURITY_ATTRIBUTES)));
        Marshal.StructureToPtr(sa, pSa, false);
        IntPtr hHiddenDesktop = CreateDesktop(desktopName, IntPtr.Zero, IntPtr.Zero, 0, DESKTOP_ALL_ACCESS, pSa);
        Marshal.FreeHGlobal(pSa);
        return hHiddenDesktop != IntPtr.Zero;
    }

    public static int RunApplicationInDesktop(string ExePath,string CmdLine, string DesktopName){
        STARTUPINFO si = new STARTUPINFO();
        si.cb = Marshal.SizeOf(typeof(STARTUPINFO));
        si.lpDesktop = DesktopName;
        PROCESS_INFORMATION pi;
        int processId=0;
        bool created = CreateProcess(ExePath, CmdLine, IntPtr.Zero, IntPtr.Zero, true, 0, IntPtr.Zero, null, ref si, out pi);
        if (created)
        {
            processId = pi.dwProcessId;
            // CloseHandle(pi.hProcess);
            // CloseHandle(pi.hThread);
        }
        return processId;
    }

}
'@
    if (!$Global:UseSecurE8Utils) {
        try {
            Add-Type -TypeDefinition $source 
        }
        catch {
            Write-VerboseInfo -InputObject "Failed to add type. Error: $($_.Exception.Message)" -Title "AddTypeForHiddenDesktop"
        }    
    }
}
AddTypeForHiddenDesktop #initialize at start to avoid failing on Record-Log

function GetCurrentDesktop {
    param (
    )
    $currentDesktop = [HiddenDesktopApp]::GetCurrentDesktopName()
    return $currentDesktop
}

function Record-Log {
    param (
        [Parameter(Mandatory = $true)]
        [string]$Message
    )
    if (!$Global:Verbose) {
        return
    }
    #return #uncomment in production
    $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    Add-Content -Path "$Global:ScriptPathRoot\PSTrustCenterLog.txt" -Value "[ParentApp-$((GetCurrentDesktop))][$timestamp] - $Message" -ErrorAction SilentlyContinue
    Write-Host "[ParentApp-$((GetCurrentDesktop))][$timestamp] - $Message" -ForegroundColor Yellow -BackgroundColor DarkBlue
}


function Show-Logo {
    param ()
    # Clear-Host
    Write-host -ForegroundColor Blue @'
                                                                                                             *****
           *+++++++++                                                                  +++++****************** ***
         ++++++++++++++                                                                ++++********* *********** *
         +++++++++++++++                                                               +++++*       ****** ****** 
        +++++*     +++        *++++++          +++++++     ++++      +++++      ++++++ +++++*       *****  #***** 
         ++++++++           ++++++++++++    +++++++++++++  +++++     +++++   +++++++++ +++++*+****************##  
         +++++++++++++    +++++++++++++++ ++++++++++++++++ +++++     +++++  ++++++++++ +++***********#*********** 
           ++++++++++++   +++++   +++++  +++++++     +++   +++++     +++++ ++++++      *+**************##*********
                 *++++++ +++++  ++++++ +++++++             +++++     +++++ ++++++      ******      *****     *****
         ++++      +++++++++++++++++  +++++++              ++++*     +++++ ++++++      ******      *****     *****
        +++++++   +++++++ ++++++++  +++++++  +++*   +++++  +++++    ++++++ ++++++      *********** ******* *******
         ++++++++++++++*    ++++++++++++++  +++++++++++++  +++++++++++++++ ++++++      ************************** 
          *+++++++++++       +++++++++++     +++++++++++    ++++++++++++++ ++++++      ************** *********                            
                                                                                                                                                                         
'@
    Write-Host -ForegroundColor White "$("`t"*15) Essential Eight Collector Tool $global:SecurE8Version `n"
    Write-Host -ForegroundColor White @'
 
 * Copyright (C) SecurE8 PTY LTD
 *
 * SecurE8 is free and open-source software released under the MIT License.
   You may use, copy, modify and distribute it under the terms of that licence:
   https://secure8audit.com.au/terms-of-service-agreement/
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND. By proceeding
   you accept the licence and all risk of running this audit on your systems.

'@
}

#utility functions
function IsISE {
    return $null -ne $psISE
}

function IsVSCode {
    return $env:TERM_PROGRAM -eq 'vscode'
}

#########################################################################################
#################################GPO Parse File##########################################
#########################################################################################
###########################################################
#
#  Group Policy - Registry Policy parser module
#
#  Copyright (c) Microsoft Corporation, 2016
#
###########################################################

data LocalizedData {
    # culture="en-US"
    ConvertFrom-StringData @'
    InvalidHeader = File '{0}' has an invalid header.
    InvalidVersion = File '{0}' has an invalid version. It should be 1.
    InvalidFormatBracket = File '{0}' has an invalid format. A [ or ] was expected at location {1}.
    InvalidFormatSemicolon = File '{0}' has an invalid format. A ; was expected at location {1}.
    OnlyCreatingKey = Some values are null. Only the registry key is created.
    InvalidPath = Path {0} doesn't point to an existing registry key/property.
    InternalError = Internal error while creating a registry entry for {0}
    InvalidIntegerSize = Invalid size for an integer. Must be less than or equal to 8.
'@
}

Enum RegType {
    REG_NONE = 0	# No value type
    REG_SZ = 1	# Unicode null terminated string
    REG_EXPAND_SZ = 2	# Unicode null terminated string (with environmental variable references)
    REG_BINARY = 3	# Free form binary
    REG_DWORD = 4	# 32-bit number
    REG_DWORD_LITTLE_ENDIAN = 4	# 32-bit number (same as REG_DWORD)
    REG_DWORD_BIG_ENDIAN = 5	# 32-bit number
    REG_LINK = 6	# Symbolic link (Unicode)
    REG_MULTI_SZ = 7	# Multiple Unicode strings, delimited by \0, terminated by \0\0
    REG_RESOURCE_LIST = 8  # Resource list in resource map
    REG_FULL_RESOURCE_DESCRIPTOR = 9  # Resource list in hardware description
    REG_RESOURCE_REQUIREMENTS_LIST = 10
    REG_QWORD = 11 # 64-bit number
    REG_QWORD_LITTLE_ENDIAN = 11 # 64-bit number (same as REG_QWORD)
}

Class GPRegistryPolicy {
    [string]  $KeyName
    [string]  $ValueName
    [RegType] $ValueType
    [string]  $ValueLength
    [object]  $ValueData

    GPRegistryPolicy() {
        $this.KeyName = $Null
        $this.ValueName = $Null
        $this.ValueType = [RegType]::REG_NONE
        $this.ValueLength = 0
        $this.ValueData = $Null
    }

    GPRegistryPolicy(
        [string]  $KeyName,
        [string]  $ValueName,
        [RegType] $ValueType,
        [string]  $ValueLength,
        [object]  $ValueData
    ) {
        $this.KeyName = $KeyName
        $this.ValueName = $ValueName
        $this.ValueType = $ValueType
        $this.ValueLength = $ValueLength
        $this.ValueData = $ValueData
    }

    [string] GetRegTypeString() {
        [string] $Result = ""

        switch ($this.ValueType) {
            ([RegType]::REG_SZ) { $Result = "String" }
            ([RegType]::REG_EXPAND_SZ) { $Result = "ExpandString" }
            ([RegType]::REG_BINARY) { $Result = "Binary" }
            ([RegType]::REG_DWORD) { $Result = "DWord" }
            ([RegType]::REG_MULTI_SZ) { $Result = "MultiString" }
            ([RegType]::REG_QWORD) { $Result = "QWord" }
            default { $Result = "" }
        }

        return $Result
    }

    static [RegType] GetRegTypeFromString( [string] $Type ) {
        $Result = [RegType]::REG_NONE

        switch ($Type) {
            "String" { $Result = [RegType]::REG_SZ }
            "ExpandString" { $Result = [RegType]::REG_EXPAND_SZ }
            "Binary" { $Result = [RegType]::REG_BINARY }
            "DWord" { $Result = [RegType]::REG_DWORD }
            "MultiString" { $Result = [RegType]::REG_MULTI_SZ }
            "QWord" { $Result = [RegType]::REG_QWORD }
            default { $Result = [RegType]::REG_NONE }
        }

        return $Result
    }
}

Function New-GPRegistryPolicy {
    param (
        [Parameter(Mandatory = $true, Position = 0)]
        [ValidateNotNullOrEmpty()]
        [string]
        $keyName,

        [Parameter(Position = 1)]
        [string]
        $valueName = $null,

        [Parameter(Position = 2)]
        [RegType]
        $valueType = [RegType]::REG_NONE,

        [Parameter(Position = 3)]
        [string]
        $valueLength = $null,

        [Parameter(Position = 4)]
        [object]
        $valueData = $null
    )

    $Policy = [GPRegistryPolicy]::new($keyName, $valueName, $valueType, $valueLength, $valueData)

    return $Policy;
}

Function Assert {
    param (
        [Parameter(Mandatory)]
        $Condition,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]
        $ErrorMessage
    )

    if (!$Condition) {
        Fail -ErrorMessage $ErrorMessage;
    }
}

Function Fail {
    param (
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]
        $ErrorMessage
    )

    throw $ErrorMessage
}

Function Read-PolFile {
    [Alias("Parse-PolFile")]    
    [OutputType([Array])]
    param (
        [Parameter(Mandatory = $true, Position = 0)]
        [string]
        $Path
    )

    [Array] $RegistryPolicies = @()
    $index = 0

    [string] $policyContents = Get-Content $Path -Raw
    if ( $PSVersionTable.PSVersion.Major -le "5") {
        [byte[]] $policyContentInBytes = Get-Content $Path -Raw -Encoding Byte
    }
    elseif ($PSVersionTable.PSVersion.Major -gt "5") {
        [byte[]] $policyContentInBytes = get-content $path -AsByteStream -Raw
    }

    # 4 bytes are the signature PReg
    $signature = [System.Text.Encoding]::ASCII.GetString($policyContents[0..3])
    $index += 4
    Assert ($signature -eq 'PReg') ($LocalizedData.InvalidHeader -f $Path)

    # 4 bytes are the version
    $version = [System.BitConverter]::ToInt32($policyContentInBytes, 4)
    $index += 4
    Assert ($version -eq 1) ($LocalizedData.InvalidVersion -f $Path)

    # Start processing at byte 8
    while ($index -lt $policyContents.Length - 2) {
        [string]$keyName = $null
        [string]$valueName = $null
        [int]$valueType = $null
        [int]$valueLength = $null

        [object]$value = $null

        # Next UNICODE character should be a [
        $leftbracket = [System.BitConverter]::ToChar($policyContentInBytes, $index)
        Assert ($leftbracket -eq '[') "Missing the openning bracket"
        $index += 2

        # Next UNICODE string will continue until the ; less the null terminator
        $semicolon = $policyContents.IndexOf(";", $index)
        Assert ($semicolon -ge 0) "Failed to locate the semicolon after key name."
        $keyName = [System.Text.Encoding]::UNICODE.GetString($policyContents[($index)..($semicolon - 3)]) # -3 to exclude the null termination and ';' characters
        $index = $semicolon + 2

        # Next UNICODE string will continue until the ; less the null terminator
        $semicolon = $policyContents.IndexOf(";", $index)
        Assert ($semicolon -ge 0) "Failed to locate the semicolon after value name."
        $valueName = [System.Text.Encoding]::UNICODE.GetString($policyContents[($index)..($semicolon - 3)]) # -3 to exclude the null termination and ';' characters
        $index = $semicolon + 2

        # Next DWORD will continue until the ;
        $semicolon = $index + 4 # DWORD Size
        Assert ([System.BitConverter]::ToChar($policyContentInBytes, $semicolon) -eq ';') "Failed to locate the semicolon after value type."
        $valueType = [System.BitConverter]::ToInt32($policyContentInBytes, $index)
        $index = $semicolon + 2 # Skip ';'

        # Next DWORD will continue until the ;
        $semicolon = $index + 4 # DWORD Size
        Assert ([System.BitConverter]::ToChar($policyContentInBytes, $semicolon) -eq ';') "Failed to locate the semicolon after value length."
        $valueLength = Convert-StringToInt -ValueString $policyContentInBytes[$index..($index + 3)]
        $index = $semicolon + 2 # Skip ';'

        if ($valueLength -gt 0) {
            # String types less the null terminator for REG_SZ and REG_EXPAND_SZ
            # REG_SZ: string type (ASCII)
            if ($valueType -eq [RegType]::REG_SZ) {
                [string] $value = [System.Text.Encoding]::UNICODE.GetString($policyContents[($index)..($index + $valueLength - 3)]) # -3 to exclude the null termination and ']' characters
                $index += $valueLength
            }

            # REG_EXPAND_SZ: string, includes %ENVVAR% (expanded by caller) (ASCII)
            if ($valueType -eq [RegType]::REG_EXPAND_SZ) {
                [string] $value = [System.Text.Encoding]::UNICODE.GetString($policyContents[($index)..($index + $valueLength - 3)]) # -3 to exclude the null termination and ']' characters
                $index += $valueLength
            }

            # For REG_MULTI_SZ leave the last null terminator
            # REG_MULTI_SZ: multiple strings, delimited by \0, terminated by \0\0 (ASCII)
            if ($valueType -eq [RegType]::REG_MULTI_SZ) {
                [string] $value = [System.Text.Encoding]::UNICODE.GetString($policyContents[($index)..($index + $valueLength - 3)])
                $index += $valueLength
            }

            # REG_BINARY: binary values
            if ($valueType -eq [RegType]::REG_BINARY) {
                [byte[]] $value = $policyContentInBytes[($index)..($index + $valueLength - 1)]
                $index += $valueLength
            }
        }

        # DWORD: (4 bytes) in little endian format
        if ($valueType -eq [RegType]::REG_DWORD) {
            $value = Convert-StringToInt -ValueString $policyContentInBytes[$index..($index + 3)]
            $index += 4
        }

        # QWORD: (8 bytes) in little endian format
        if ($valueType -eq [RegType]::REG_QWORD) {
            $value = Convert-StringToInt -ValueString $policyContentInBytes[$index..($index + 7)]
            $index += 8
        }

        # Next UNICODE character should be a ]
        $rightbracket = $policyContents.IndexOf("]", $index) # Skip over null data value if one exists
        Assert ($rightbracket -ge 0) "Missing the closing bracket."
        $index = $rightbracket + 2

        $entry = New-GPRegistryPolicy $keyName $valueName $valueType $valueLength $value

        $RegistryPolicies += $entry
    }

    return $RegistryPolicies
}



Function Get-GPOSettings {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string]$RegistryKey,
        
        [Parameter(Mandatory = $false)]
        [string]$ValueName,

        [Parameter(Mandatory = $false)]
        [string]$ValueDataPrefix,

        [Parameter(Mandatory = $false)]
        [ValidateSet('Machine', 'User')]
        [string]$Scope = 'Machine'
    )
    
    # Retrieve the domain's distinguished name using ADSI
    $distinguishedName = ""
    try {
        $distinguishedName = ([ADSI]"").distinguishedName
        Write-Verbose "Successfully found domain: $distinguishedName"
    }
    catch {
        Write-Error "Could not get domain distinguishedName. Are you on a domain-joined machine? Error: $_"
        return
    }

    # Set up a DirectorySearcher to find all GPO containers.
    $domain = New-Object System.DirectoryServices.DirectorySearcher
    $domain.SearchRoot = [ADSI]"LDAP://$distinguishedName"
    $domain.Filter = "(objectClass=groupPolicyContainer)"
    $domain.PropertiesToLoad.Add("displayname") | Out-Null
    $domain.PropertiesToLoad.Add("cn") | Out-Null

    # Retrieve all GPO objects.
    $gpos = $null
    try {
        $gpos = $domain.FindAll()
    }
    catch {
        Write-Error "Failed to find GPOs. Error: $_"
        return
    }

    if ($null -eq $gpos -or $gpos.Count -eq 0) {
        Write-Verbose "No GPOs found in the domain."
        return @()
    }

    Write-Verbose "Found $($gpos.Count) GPOs. Checking each for '$RegistryKey' in scope '$Scope'..."

    # Create an empty array to hold our custom objects.
    $results = @()

    foreach ($gpo in $gpos) {
        # Retrieve the display name and GUID of the GPO.
        $gpoName = $gpo.Properties["displayname"][0]
        $gpoGUID = $gpo.Properties["cn"][0]
        $gpoPath = "\\$env:USERDNSDOMAIN\SYSVOL\$env:USERDNSDOMAIN\Policies\$gpoGUID"
        Write-Verbose "Checking GPO '$gpoName'..."

        # Build the path to the specified Registry.pol file (Machine or User)
        $registryPolPath = "$gpoPath\$($Scope.ToLower())\Registry.pol"
        Write-Verbose "  Path: $registryPolPath"
    
        if (Test-Path $registryPolPath) {
            Write-Verbose "  Parsing $gpoName ($registryPolPath)..."
            # Parse the Registry.pol file.
            $policyEntries = Parse-PolFile -Path $registryPolPath
        
            if ($policyEntries) {
                Write-Verbose "  Found $($policyEntries.Count) entries in .pol file."
                
                # 1. Find all entries for that registry KEY
                $matchingEntries = $policyEntries | Where-Object { 
                    $_.KeyName.Trim() -eq $RegistryKey
                }

                # 2. Further filter if specified
                if ($PSBoundParameters.ContainsKey('ValueName')) {
                    $matchingEntries = $matchingEntries | Where-Object { $_.ValueName.Trim() -eq $ValueName }
                }
                elseif ($PSBoundParameters.ContainsKey('ValueDataPrefix')) {
                    # This handles REG_MULTI_SZ as $ValueData will be an array
                    $matchingEntries = $matchingEntries | Where-Object { 
                        ($_.ValueData -is [string] -and $_.ValueData.StartsWith($ValueDataPrefix)) -or
                        ($_.ValueData -is [array] -and ($_.ValueData | Where-Object { $_.StartsWith($ValueDataPrefix) }))
                    }
                }
                # If neither ValueName nor ValueDataPrefix is provided, we just return all entries for the key.
                
                # 3. If we found any, add them to the results.
                if ($matchingEntries) {
                    Write-Verbose "  >>> SUCCESS: Found matching policy in '$gpoName'."
                    foreach ($entry in $matchingEntries) {
                        
                        # If the value was an array (REG_MULTI_SZ) and we filtered by prefix,
                        # only return the matching lines from the array.
                        $filteredValueData = $entry.ValueData
                        if ($PSBoundParameters.ContainsKey('ValueDataPrefix') -and $entry.ValueData -is [array]) {
                            $filteredValueData = $entry.ValueData | Where-Object { $_.StartsWith($ValueDataPrefix) }
                        }

                        $results += [PSCustomObject]@{
                            GPOName   = $gpoName
                            KeyName   = $entry.KeyName
                            ValueName = $entry.ValueName
                            ValueType = $entry.ValueType
                            ValueData = $filteredValueData
                        }
                    }
                }
                else {
                    Write-Verbose "  No entries matched the specified filters in this GPO."
                }
            }
        }
        else {
            Write-Verbose "  No '$($Scope.ToLower())\Registry.pol' file found at path. Skipping."
        }
    }

    Write-Verbose "Search complete. Found $($results.Count) matching policy entries."
    
    if ($results.Count -eq 0) {
        Write-Verbose "No GPOs were found that configure this specific policy."
    }

    # Output the final table
    return $results
}

Function Get-GPOEventForwardingSettings {
    [CmdletBinding()]
    param()

    # This is a wrapper function.
    # It calls the general Get-GPOSettings function with the specific parameters for Event Forwarding.
    
    $params = @{
        RegistryKey     = 'Software\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager'
        ValueDataPrefix = 'Server='
        Scope           = 'Machine'
        #Verbose         = $PSBoundParameters['Verbose'] # Pass the verbose flag along
    }
    
    return Get-GPOSettings @params
}


Function Convert-StringToInt {
    param (
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [System.Object[]]
        $ValueString
    )

    if ($ValueString.Length -le 4) {
        [int32] $result = 0
    }
    elseif ($ValueString.Length -le 8) {
        [int64] $result = 0
    }
    else {
        Fail -ErrorMessage $LocalizedData.InvalidIntegerSize
    }

    for ($i = $ValueString.Length - 1 ; $i -ge 0 ; $i -= 1) {
        $result = $result -shl 8
        $result = $result + ([int][char]$ValueString[$i])
    }

    return $result
}
#########################################################################################
#################################GPO Parse File##########################################
#########################################################################################

#########################################################################################
#################################GPO and GROUP###########################################
#########################################################################################

Function Get-NameFromSID ([String]$sidString) {
    try {
        # Create a SecurityIdentifier object from the SID string.
        $sid = New-Object System.Security.Principal.SecurityIdentifier($sidString)
        # Translate the SID to an NTAccount object and return the account name (DOMAIN\UserName).
        $ntAccount = $sid.Translate([System.Security.Principal.NTAccount])
        return $ntAccount.Value
    }
    catch {
        Write-Error "Could not translate SID '$sidString' to NTAccount. $_"
        return $null
    }
}

Function Get-SIDFromGUID ([String]$GPOGuid) {
    $DomainDN = ([ADSI]"").distinguishedName      # e.g., "DC=contoso,DC=com"
    
    # Build the ADSI path to the GPO object (GPOs are stored under CN=Policies,CN=System).
    $GPOPath = "LDAP://CN=$GPOGuid,CN=Policies,CN=System,$DomainDN"
    $GPO = [ADSI]$GPOPath
    
    # Retrieve the security descriptor from the GPO object.
    $SD = $GPO.psbase.ObjectSecurity
    
    # The extended right for "Apply Group Policy" is identified by this GUID.
    $GPApplyGUID = [Guid] "46f9c9a0-cb89-11d0-a18c-00c04fb990b0"
    
    # Retrieve all access rules (ACE entries).
    $Rules = $SD.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])
    
    # Look for the ACE(s) with the ExtendedRight.
    $SIDFound = $Rules | Where-Object { $_.ActiveDirectoryRights -eq "ExtendedRight" } | Select-Object -ExpandProperty IdentityReference

    if ($SIDFound) {
        # Ensure $SIDFound is treated as an array.
        if (-not ($SIDFound -is [System.Array])) {
            $SIDFound = @($SIDFound)
        }
        $accountNames = foreach ($sid in $SIDFound) {
            Get-NameFromSID -sidString $sid.ToString()
        }
        return $accountNames
    }
    return $null
}

Function Get-GroupMembersTable {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$GroupAccountName
    )
    
    if (-not $GroupAccountName) { return $null }
    
    # Extract the SamAccountName from the DOMAIN\GroupName format.
    $split = $GroupAccountName -split '\\'
    if ($split.Length -eq 2) {
        $samAccountName = $split[1]
    }
    else {
        $samAccountName = $GroupAccountName
    }
    
    # Use ADSI Searcher to locate the group.
    $rootDSE = [ADSI]"LDAP://RootDSE"
    $defaultNamingContext = $rootDSE.defaultNamingContext
    $searchRoot = [ADSI]"LDAP://$defaultNamingContext"

    $ds = New-Object System.DirectoryServices.DirectorySearcher
    $ds.SearchRoot = $searchRoot
    $ds.Filter = "(&(objectClass=group)(samAccountName=$samAccountName))"
    $ds.PropertiesToLoad.Add("member") | Out-Null
    $ds.PropertiesToLoad.Add("cn") | Out-Null

    $groupResult = $ds.FindOne()
    if (-not $groupResult) {
        Write-Warning "Could not find AD group for account name: $GroupAccountName"
        return $null
    }
    
    # Check if the group has any members.
    if (-not $groupResult.Properties["member"]) {
        Write-Warning "Group $GroupAccountName has no members."
        return $null
    }
    
    $membersList = $groupResult.Properties["member"]
    $table = @()

    foreach ($memberDN in $membersList) {
        try {
            $member = [ADSI]"LDAP://$memberDN"
            # Verify that the member is a user (users typically have an objectClass containing 'user').
            $objectClasses = @($member.objectClass)
            if ($objectClasses -contains "user") {
                $memberName = $member.cn.value
                $memberSamAccount = $member.sAMAccountName.value
                $table += [PSCustomObject]@{
                    Group      = $GroupAccountName
                    MemberName = $memberName
                    SamAccount = $memberSamAccount
                }
            }
        }
        catch {
            Write-Warning "Failed to bind member DN: $memberDN"
        }
    }
    return $table
}




function GetGPOMacroTables {
    [CmdletBinding()]
    param (
    )
    
    # Define the mapping for the vbawarnings policy values.
    $macroSecurityMapping = @{
        1 = "Enable all macros"
        2 = "Disable all macros with notification"
        3 = "Disable all macros except digitally signed macros"
        4 = "Disable all without notification"
    }

    # Define search terms for policies.
    $searchTerms = @("vbawarnings", "allownetworklocations", "alllocationsdisabled")

    # Retrieve the domain's distinguished name.
    $distinguishedName = ([ADSI]"").distinguishedName

    # Set up a DirectorySearcher to find all GPO containers.
    $domain = New-Object DirectoryServices.DirectorySearcher
    $domain.SearchRoot = [ADSI]"LDAP://$distinguishedName"
    $domain.Filter = "(objectClass=groupPolicyContainer)"
    $domain.PropertiesToLoad.Add("displayname") | Out-Null
    $domain.PropertiesToLoad.Add("cn") | Out-Null

    # Retrieve all GPO objects.
    $gpos = $null
    try {
        $gpos = $domain.FindAll()
    }
    catch {
    }

    if ($null -eq $gpos) {
        return @{
            GPOTable   = $policyTable
            MacroTable = $macroTable
        }
    }

    # Create an empty array to hold our custom objects.
    $results = @()

    foreach ($gpo in $gpos) {
        # Retrieve the display name and GUID of the GPO.
        $gpoName = $gpo.Properties["displayname"][0]
        $gpoGUID = $gpo.Properties["cn"][0]
        $gpoPath = "\\$env:USERDNSDOMAIN\SYSVOL\$env:USERDNSDOMAIN\Policies\$gpoGUID"

        # Build the path to the user Registry.pol file.
        $registryPolPath = "$gpoPath\user\Registry.pol"
    
        if (Test-Path $registryPolPath) {
            # Parse the Registry.pol file.
            $policyEntries = Parse-PolFile -Path $registryPolPath
        
            if ($policyEntries) {
                # Look for entries with ValueName matching any of the search terms.
                $matchingEntries = $policyEntries | Where-Object { $searchTerms -contains $_.ValueName }
                if ($matchingEntries) {
                    # Get the account name(s) for this GPO.
                    $accountNames = Get-SIDFromGUID -GPOGuid $gpoGUID
                    # Ensure we have an array even if there's only a single value.
                    if ($accountNames -and -not ($accountNames -is [System.Array])) {
                        $accountNames = @($accountNames)
                    }
                
                    foreach ($entry in $matchingEntries) {
                        if ($entry.ValueName -eq "vbawarnings") {
                            $valueInt = [int]$entry.ValueData
                            $action = $macroSecurityMapping[$valueInt]
                            if (-not $action) {
                                $action = "Unknown: $valueInt"
                            }
                        }
                        elseif (($entry.ValueName -eq "allownetworklocations") -or ($entry.ValueName -eq "alllocationsdisabled")) {
                            # Convert 0 or 1 to Disabled or Enabled.
                            $valueInt = [int]$entry.ValueData
                            switch ($valueInt) {
                                0 { $action = "Disabled" }
                                1 { $action = "Enabled" }
                                default { $action = "Unknown: $valueInt" }
                            }
                        }
                        else {
                            $action = $entry.ValueData
                        }
                    
                        if ($accountNames) {
                            foreach ($groupName in $accountNames) {
                                $results += [PSCustomObject]@{
                                    GPOName   = $gpoName
                                    GroupName = $groupName
                                    KeyName   = $entry.KeyName
                                    ValueName = $entry.ValueName
                                    ValueData = $action
                                }
                            }
                        }
                        else {
                            $results += [PSCustomObject]@{
                                GPOName   = $gpoName
                                GroupName = $null
                                KeyName   = $entry.KeyName
                                ValueName = $entry.ValueName
                                ValueData = $action
                            }
                        }
                    }
                }
            }
        }
    }

    # Output the main GPO and policy table.
    Write-Verbose "GPO and Policy Table for Macro Strategy and Additional Policies:"
    $results = $results | Sort-Object KeyName, GPOName
    $results | Format-Table -AutoSize |  Out-String |  Write-Verbose
    

    # Generate a new table for group membership for each unique AccountName.
    $groupNames = $results | Where-Object { $null -ne $_.GroupName } | Select-Object -ExpandProperty GroupName -Unique | Where-Object { $_ }
    $groupMembersResults = @()

    foreach ($group in $groupNames) {
        $membersTable = Get-GroupMembersTable -GroupAccountName $group
        if ($membersTable) {
            $groupMembersResults += $membersTable
        }
    }

    if ($groupMembersResults) {
        Write-Verbose "`nGroup Members Table to be inserted as file in ISM-1671:"
        Write-Verbose "This file should be called MacroMembers.csv"
        $groupMembersResults | Format-Table -AutoSize | Out-String | Write-Verbose
    }
    return @{
        GPOTable   = $results
        MacroTable = $groupMembersResults
    }
}
#########################################################################################
#################################GPO and GROUP###########################################
#########################################################################################


#########################################################################################
#################################CMSSoftware#############################################
#########################################################################################
Function Highlight-OutdatedSoftwareInExcel {
    Param(
        [string]$CSV32 = "",
        [string]$CSV64 = "",
        [string]$ExcelOut = ""
    )

    # Load CSV data
    $data32 = Import-Csv -Path $CSV32
    $data64 = Import-Csv -Path $CSV64
    $combined = $data32 + $data64
    # Write-host $(($combined | Measure-object).count)

    # Determine latest version for each ProductName
    $latestVersionMap32 = @{}
    foreach ($item in $combined) {
        $name = $item.ProductName
        try {
            $version = [Version]$item.ProductVersion
        }
        catch {
            continue
        }

        if ($latestVersionMap32.ContainsKey($name)) {
            if ($version -gt $latestVersionMap32[$name]) {
                $latestVersionMap32[$name] = $version
            }
        }
        else {
            $latestVersionMap32[$name] = $version
        }
    }

    # Add 'Outdated' flag
    foreach ($item in $combined) {
        try {
            $version = [Version]$item.ProductVersion
            $latest = $latestVersionMap32[$item.ProductName]
            $item | Add-Member -NotePropertyName "Outdated" -NotePropertyValue ($version -lt $latest) -Force
        }
        catch {
            $item | Add-Member -NotePropertyName "Outdated" -NotePropertyValue $true -Force
        }
    }

    # Write-Host Writing out data...
    $combined | Export-Csv -Path "$Global:TempPathRoot\export.csv" -NoTypeInformation
    

    # Start Excel
    $excel = New-Object -ComObject Excel.Application
    $excel.Visible = $false
    $workbook = $excel.Workbooks.open("$Global:TempPathRoot\export.csv")
    #$workbook = $excel.Workbooks.Add()
    $sheet32 = $workbook.Sheets.Item(1)
    $sheet32.name = "CMSoftware"

    # Write headers
    $headers = $combined[0].psobject.Properties.Name
    for ($col = 0; $col -lt $headers.Count; $col++) {
        $sheet32.Cells.Item(1, $col + 1).Value2 = $headers[$col]
        $sheet32.Cells.Item(1, $col + 1).Font.Bold = $true
    }

    <# Write data
    for ($row = 0; $row -lt $combined.Count; $row++) {
        for ($col = 0; $col -lt $headers.Count; $col++) {
            $value = $combined[$row].$($headers[$col])
            $sheet32.Cells.Item($row + 2, $col + 1).Value2 = "$value"
        }
    } #>

    # Format as table with autofilter
    $lastRow = $combined.Count + 1
    $lastCol = $headers.Count
    $range = $sheet32.Range("A1", $sheet32.Cells.Item($lastRow, $lastCol))
    $range.AutoFilter() | Out-Null
    $range.EntireColumn.AutoFit() | Out-Null

    $rangeAddress = $sheet32.Range("A1", $sheet32.Cells.Item($lastRow, $lastCol)).Address()
    $table = $sheet32.ListObjects.Add(1, $sheet32.Range($rangeAddress), $null, 1)
    $table.Name = "SoftwareInventory"
    $table.TableStyle = "TableStyleMedium9"


    # Determine the Outdated column index from headers (adjust if needed)
    $outdatedColIndex = $headers.IndexOf("Outdated") + 1

    # Create a range for the entire data area (excluding header row)
    $dataRange = $sheet32.Range($sheet32.Cells.Item(2, 1), $sheet32.Cells.Item($lastRow, $lastCol))

    # Get the address for the Outdated column in the first data row, with absolute column and relative row.
    $firstDataRow = 2
    $cellAddress = $sheet32.Cells.Item($firstDataRow, $outdatedColIndex).Address($false, $true)  # e.g., returns "$F2"

    # Build the formula so it checks the Outdated cell in the current row.
    $formula = "=$cellAddress=TRUE"

    # Add a conditional formatting rule using the xlExpression type (2)
    $cf = $dataRange.FormatConditions.Add(2, $null, $formula)

    # Set formatting properties to mimic the "Bad" style (adjust color values as needed)
    $cf.Interior.Color = 13551615  # Light red fill
    $cf.Font.Color = 255           # Red font

    <# Highlight outdated rows
    for ($row = 2; $row -le $lastRow; $row++) {
        $outdatedValue = $sheet32.Cells.Item($row, $headers.IndexOf("Outdated") + 1).Value2
        if ($outdatedValue -eq $true) {
            $sheet32.Range($sheet32.Cells.Item($row, 1), $sheet32.Cells.Item($row, $lastCol)).Style = "Bad"
        }
    }#>

    # === Create "Information" worksheet ===
    $infoSheet = $workbook.Sheets.Add()
    $infoSheet.Name = "Information"
    $infoSheet.Move($workbook.Sheets.Item(1))

    # === 1. Top 20 Outdated Software (with per-software percentage) ===

    $totalByProduct = @{}
    $combined | Group-Object ProductName | ForEach-Object {
        $totalByProduct[$_.Name] = $_.Count
    }

    $topOutdated = $combined | Where-Object {
        $_.Outdated -eq $true -and
        -not [string]::IsNullOrWhiteSpace($_.ProductName)
    } |
    Group-Object ProductName |
    Sort-Object Count -Descending |
    Select-Object -First 20 |
    ForEach-Object {
        $total = $totalByProduct[$_.Name]
        [PSCustomObject]@{
            ProductName   = $_.Name
            OutdatedCount = $_.Count
            Percentage    = if ($total -gt 0) { "{0:N2}%" -f ( ($_.Count / $total) * 100 ) } else { "0%" }
        }
    }

    $infoSheet.Cells.Item(3, 1).Value2 = "Top 20 Outdated Software"
    $infoSheet.Cells.Item(4, 1).Value2 = "ProductName"
    $infoSheet.Cells.Item(4, 2).Value2 = "OutdatedCount"
    $infoSheet.Cells.Item(4, 3).Value2 = "Percentage"
    $infoSheet.Range("A4:C4").Font.Bold = $true

    $row = 5
    foreach ($item in $topOutdated) {
        $infoSheet.Cells.Item($row, 1).Value2 = "$($item.ProductName)"
        $infoSheet.Cells.Item($row, 2).Value2 = "$($item.OutdatedCount)"
        $infoSheet.Cells.Item($row, 3).Value2 = "$($item.Percentage)"
        $row++
    }
    $rangeTopOutdated = $infoSheet.Range("A4", $infoSheet.Cells.Item($row - 1, 3))
    $chartRange = $infoSheet.Range("A4", $infoSheet.Cells.Item($row - 1, 2))
    $table1 = $infoSheet.ListObjects.Add(1, $rangeTopOutdated, $null, 1)
    $table1.Name = "TopOutdated"
    $table1.TableStyle = "TableStyleMedium9"

    # === Chart 1: Top 20 Outdated Software ===
    $chart1 = $infoSheet.Shapes.AddChart2(251, 5, 300, 20, 500, 300).Chart
    [void]$chart1.SetSourceData($chartRange)
    $chart1.ChartType = 51
    $chart1.HasTitle = $true
    $chart1.ChartTitle.Text = "Top 20 Outdated Software"

    # === 2. Top 10 Recently Installed Software ===
    $topRecent = $combined | Where-Object {
        -not [string]::IsNullOrWhiteSpace($_.ProductName)
    } | Sort-Object {
        try { [datetime]$_.InstallDate } catch { [datetime]"1900-01-01" }
    } -Descending | Select-Object -First 10

    $startRow = $row + 3
    $infoSheet.Cells.Item($startRow - 1, 1).Value2 = "Top 10 Recently Installed Software"
    $infoSheet.Cells.Item($startRow, 1).Value2 = "ComputerName"
    $infoSheet.Cells.Item($startRow, 2).Value2 = "ProductName"
    $infoSheet.Cells.Item($startRow, 3).Value2 = "InstallDate"
    $infoSheet.Range(
        $infoSheet.Cells.Item($startRow, 1),
        $infoSheet.Cells.Item($startRow, 3)
    ).Font.Bold = $true

    $dataRow = $startRow + 1
    foreach ($item in $topRecent) {
        $infoSheet.Cells.Item($dataRow, 1).Value2 = "$($item.ComputerName)"
        $infoSheet.Cells.Item($dataRow, 2).Value2 = "$($item.ProductName)"
        $infoSheet.Cells.Item($dataRow, 3).Value2 = "$($item.InstallDate)"
        $dataRow++
    }
    $rangeTopRecent = $infoSheet.Range(
        $infoSheet.Cells.Item($startRow, 1),
        $infoSheet.Cells.Item($dataRow - 1, 3)
    )
    $table2 = $infoSheet.ListObjects.Add(1, $rangeTopRecent, $null, 1)
    $table2.Name = "TopRecent"
    $table2.TableStyle = "TableStyleMedium9"

    # === Chart 2: Top 10 Recently Installed Software ===
    $chart2Range = $infoSheet.Range($infoSheet.Cells.Item($startRow + 1, 2), $infoSheet.Cells.Item($dataRow - 1, 3))
    $chart2 = $infoSheet.Shapes.AddChart2(251, 4, 350, 350, 500, 300).Chart
    $chart2.SetSourceData($chart2Range)
    $chart2.ChartType = 4
    $chart2.HasTitle = $true
    $chart2.ChartTitle.Text = "Top 10 Recently Installed Software"
    $chart2.Axes(1).HasTitle = $true
    $chart2.Axes(1).AxisTitle.Text = "Product Name"
    $chart2.Axes(2).HasTitle = $true
    $chart2.Axes(2).AxisTitle.Text = "Install Date"

    # === 3. Software Deployment Count ===
    $groupedSoftware = $combined | Where-Object {
        -not [string]::IsNullOrWhiteSpace($_.ProductName) -and
        -not [string]::IsNullOrWhiteSpace($_.ProductVersion)
    } |
    Group-Object -Property ProductName, ProductPublisher, ProductVersion |
    Sort-Object Count -Descending |
    ForEach-Object {
        [PSCustomObject]@{
            ProductName      = $_.Group[0].ProductName
            ProductPublisher = $_.Group[0].ProductPublisher
            ProductVersion   = $_.Group[0].ProductVersion
            InstallCount     = $_.Count
        }
    }

    $startRow = $dataRow + 3
    $infoSheet.Cells.Item($startRow - 1, 1).Value2 = "Software Deployment Count"
    $infoSheet.Cells.Item($startRow, 1).Value2 = "ProductName"
    $infoSheet.Cells.Item($startRow, 2).Value2 = "ProductPublisher"
    $infoSheet.Cells.Item($startRow, 3).Value2 = "ProductVersion"
    $infoSheet.Cells.Item($startRow, 4).Value2 = "InstallCount"
    $infoSheet.Range(
        $infoSheet.Cells.Item($startRow, 1),
        $infoSheet.Cells.Item($startRow, 4)
    ).Font.Bold = $true

    $dataRow2 = $startRow + 1
    foreach ($item in $groupedSoftware) {
        $infoSheet.Cells.Item($dataRow2, 1).Value2 = "$($item.ProductName)"
        $infoSheet.Cells.Item($dataRow2, 2).Value2 = "$($item.ProductPublisher)"
        $infoSheet.Cells.Item($dataRow2, 3).Value2 = "$($item.ProductVersion)"
        $infoSheet.Cells.Item($dataRow2, 4).Value2 = "$($item.InstallCount)"
        $dataRow2++
    }

    $rangeSoftwareCount = $infoSheet.Range(
        $infoSheet.Cells.Item($startRow, 1),
        $infoSheet.Cells.Item($dataRow2 - 1, 4)
    )
    $table3 = $infoSheet.ListObjects.Add(1, $rangeSoftwareCount, $null, 1)
    $table3.Name = "SoftwareCount"
    $table3.TableStyle = "TableStyleMedium9"

    # === Chart 3: Pie Chart using existing SoftwareCount table (copying top 5 rows) ===
    $rowPieStart = $dataRow2 + 3
    $rowPieHeader = $rowPieStart
    $rowPieData = $rowPieStart + 1

    $infoSheet.Cells.Item($rowPieHeader - 1, 1).Value2 = "Top 10 Software Deployments"
    $infoSheet.Cells.Item($rowPieHeader, 1).Value2 = "ProductName"
    $infoSheet.Cells.Item($rowPieHeader, 2).Value2 = "InstallCount"
    $infoSheet.Range("A$rowPieHeader:B$rowPieHeader").Font.Bold = $true

    for ($i = 0; $i -lt 10; $i++) {
        $infoSheet.Cells.Item($rowPieData + $i, 1).Value2 = $infoSheet.Cells.Item($startRow + 1 + $i, 1).Value2
        $installCount = $infoSheet.Cells.Item($startRow + 1 + $i, 4).Value2
        $infoSheet.Cells.Item($rowPieData + $i, 2).Value2 = "$installCount"
    }

    $rangePie = $infoSheet.Range(
        $infoSheet.Cells.Item($rowPieHeader, 1),
        $infoSheet.Cells.Item($rowPieData + 9, 2)
    )

    # Format as table
    $tablePie = $infoSheet.ListObjects.Add(1, $rangePie, $null, 1)
    $tablePie.Name = "Top10SoftwarePie"
    $tablePie.TableStyle = "TableStyleMedium9"

    $chart3 = $infoSheet.Shapes.AddChart2(251, 5, 900, 20, 400, 300).Chart
    $chart3.SetSourceData($rangePie)
    $chart3.ChartType = 5
    $chart3.HasTitle = $true
    $chart3.ChartTitle.Text = "Top 10 Software Deployment Share"
    $chart3.ApplyDataLabels() | Out-Null

    $infoSheet.Columns.AutoFit() | Out-Null
    
    $workbook.SaveAs("$ExcelOut", [Microsoft.Office.Interop.Excel.XlFileFormat]::xlOpenXMLWorkbook)
    [void]$workbook.Close()
    [void]$excel.Quit()

    [void][System.Runtime.Interopservices.Marshal]::ReleaseComObject($excel)
    [void][System.GC]::Collect()
    [void][System.GC]::WaitForPendingFinalizers()
    
    try {
        [void][IO.File]::Delete("$Global:TempPathRoot\export.csv")
    }
    catch {
    }
    
}

Function Get-ExecutionTime {
    # Calculate the difference between the current time and the start time.
    $execTime = (Get-Date) - $StartTime
    # Return the elapsed time formatted as: days:hours:minutes:seconds:milliseconds.
    return '{0:000}:{1:00}:{2:00}:{3:00}:{4:000}' -f $execTime.Days, $execTime.Hours, $execTime.Minutes, $execTime.Seconds, $execTime.Milliseconds
}


function IsJSONTestData {
    return [System.IO.Directory]::Exists("$PSScriptRoot\JSONTestData")
}


function CreateResAdminUserRightsHtml {
    param (
        $RestrictAdminTableData
    )

    if (!$RestrictAdminTableData) {
        return
    }

    if ($RestrictAdminTableData.Count -eq 0) {
        return
    }
    
    $TableData = $null 
    $TableData = [pscustomobject]@{Rows = @($RestrictAdminTableData) }

    # if ($RestrictAdminTableData.Count -gt 40) {
    if ($RestrictAdminTableData.Count -gt 0) {
        $html = @"
        <!DOCTYPE html>
        <html>
        <head>
        <style>
                body {
                    font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
                    background-color: #1e1e2f;
                    color: #ffffff;
                    margin: 0;
                    padding: 20px;
                }
        
                h2 {
                    text-align: center;
                    color: #ffffff;
                    margin-bottom: 30px;
                    font-size: 28px;
                }
        
                .table-container {
                    background-color: #000080;
                    padding: 25px;
                    border-radius: 12px;
                    max-width: 1000px;
                    margin: auto;
                    overflow-x: auto;
                    box-shadow: 0 4px 20px rgba(0, 0, 0, 0.4);
                }
        
                table {
                    border-collapse: collapse;
                    width: 100%;
                    font-size: 14px;
                }
        
                td {
                    padding: 6px 10px;
                    color: #ffffff;
                    vertical-align: top;
                }
        
                tr:not(:last-child) td {
                    border-bottom: 1px solid rgba(255, 255, 255, 0.1);
                }
        
                .merge12 {
                    background-color: gold;
                    font-weight: bold;
                    color: #000000;
                    border-radius: 6px;
                }
        
                .merge23 {
                    background-color: #d3d3d3;
                    color: #000000;
                    border-radius: 6px;
                }
        
                .disabled {
                    background-color: #cc0000;
                    color: #ffffff;
                    font-weight: bold;
                    border-radius: 6px;
                }
        
                /* Optional: Column width behavior */
                .cell1 { width: 20%; }
                .cell2 { width: 20%; }
                .cell3 { width: 60%; }
            </style>
        </head>
        <body>
        <h2 style="text-align: center; color: white;">User Rights Map</h2>
        <div class="table-container">
        <table>
"@
        
        
        # Generate each row
        foreach ($row in $TableData.Rows) {
            $mergeType = $row.MergeType
            $data = $row.Data
        
            switch ($mergeType) {
                1 {
                    $html += "<tr><td colspan='2' class='merge12'>$data</td><td></td></tr>`n"
                }
                2 {
                    $html += "<tr><td colspan='2'>$data</td><td></td></tr>`n"
                }
                3 {
                    $html += "<tr><td></td><td colspan='2' class='merge23'>$data</td></tr>`n"
                }
                default {
                    $class = ""
                    if ($data -match "DISABLED") {
                        $class = " class='disabled'"
                    }
                    $html += "<tr><td></td><td></td><td$class>$data</td></tr>`n"
                }
            }
        }
        
        # Finish the HTML structure
        $html += @"
        </table>
        </div>
        </body>
        </html>
"@

        $json = $RestrictAdminTableData | ConvertTo-Json -Depth 10 -Compress:$false

        $html += @"
<!--JSONDATA
$json
JSONDATA-->
"@


        return $html
    }
}

function Get-AsrRuleJustification {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Guid
    )

    # --- Error handling: ensure Defender cmdlets exist ---
    $hasMpComputerStatus = Get-Command -Name Get-MpComputerStatus -ErrorAction SilentlyContinue
    $hasMpPreference = Get-Command -Name Get-MpPreference     -ErrorAction SilentlyContinue

    if (-not $hasMpComputerStatus -or -not $hasMpPreference) {
        $normGuid = ($Guid -replace '[{}]', '').ToLower()
        return [PSCustomObject]@{
            Guid           = $normGuid
            RuleName       = $null
            State          = $null
            Status         = 'Unknown'
            Justification  = 'Microsoft Defender cmdlets are not available on this system.'
            Details        = 'The Microsoft Defender platform or PowerShell module appears to be missing or disabled. This device may be using a non-Defender AV provider or a Windows SKU without these cmdlets.'
            Recommendation = 'Install/enable Microsoft Defender Antivirus or run on a device with Defender cmdlets available. If Defender is managed by another AV, use that product''s policy interface to configure ASR-equivalent protections.'
        }
    }

    # --- Precheck: Defender real-time protection must be enabled ---
    try {
        $rtp = (Get-MpComputerStatus).RealTimeProtectionEnabled
    }
    catch {
        $rtp = $null
    }

    if ($rtp -ne $true) {
        return [PSCustomObject]@{
            Guid           = ($Guid -replace '[{}]', '').ToLower()
            RuleName       = $null
            State          = $null
            Status         = 'Ineffective'
            Justification  = 'Realtime protection is not enabled.'
            Details        = 'No ASR policy evaluation performed because real-time protection is disabled.'
            Recommendation = 'Enable real-time protection: Set-MpPreference -DisableRealtimeMonitoring $false. In managed environments, set "Real-time protection" to Enabled via Intune (Endpoint security > Antivirus) or Group Policy.'
        }
    }

    # Normalize GUID
    $normGuid = ($Guid -replace '[{}]', '').ToLower()

    # GUID -> Rule Name
    $asrRules = @{
        '56a863a9-875e-4185-98a7-b882c64b5ce5' = 'Block abuse of exploited vulnerable signed drivers'
        '7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c' = 'Block Adobe Reader from creating child processes'
        'd4f940ab-401b-4efc-aadc-ad5f3c50688a' = 'Block all Office applications from creating child processes'
        '9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2' = 'Block credential stealing from the Windows local security authority subsystem (lsass.exe)'
        'be9ba2d9-53ea-4cdc-84e5-9b1eeee46550' = 'Block executable content from email client and webmail'
        '01443614-cd74-433a-b99e-2ecdc07bfc25' = 'Block executable files from running unless they meet a prevalence, age, or trusted list criterion'
        '5beb7efe-fd9a-4556-801d-275e5ffc04cc' = 'Block execution of potentially obfuscated scripts'
        'd3e037e1-3eb8-44c8-a917-57927947596d' = 'Block JavaScript or VBScript from launching downloaded executable content'
        '3b576869-a4ec-4529-8536-b80a7769e899' = 'Block Office applications from creating executable content'
        '75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84' = 'Block Office applications from injecting code into other processes'
        '26190899-1602-49e8-8b27-eb1d0a1ce869' = 'Block Office communication application from creating child processes'
        'e6db77e5-3df2-4cf1-b95a-636979351e5b' = 'Block persistence through WMI event subscription'
        'd1e49aac-8f56-4280-b9ba-993a6d77406c' = 'Block process creations originating from PSExec and WMI commands'
        '33ddedf1-c6e0-47cb-833e-de6133960387' = 'Block rebooting machine in Safe Mode'
        'b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4' = 'Block untrusted and unsigned processes that run from USB'
        'c0033c00-d16d-4114-a5a0-dc9b3a7d2ceb' = 'Block use of copied or impersonated system tools'
        'a8f5898e-1dc8-49a9-9878-85004b8a61e6' = 'Block Webshell creation for Servers'
        '92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b' = 'Block Win32 API calls from Office macros'
        'c1db55ab-c21a-4637-bb3f-a12568109d35' = 'Use advanced protection against ransomware'
    }

    # GUID -> Rule Description (Details)
    $asrRuleDetails = @{
        '56a863a9-875e-4185-98a7-b882c64b5ce5' = 'Prevents loading of drivers that are validly signed but known to be vulnerable or actively exploited.'
        '7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c' = 'Prevents Adobe Reader from launching child processes (e.g., cmd.exe, powershell.exe) to reduce exploit chains.'
        'd4f940ab-401b-4efc-aadc-ad5f3c50688a' = 'Prevents any Office app (Word, Excel, PowerPoint, etc.) from launching child processes that attackers often abuse.'
        '9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2' = 'Mitigates credential theft by blocking unauthorized access to LSASS process memory and dumps.'
        'be9ba2d9-53ea-4cdc-84e5-9b1eeee46550' = 'Blocks running executable/script content that originates from email clients or webmail.'
        '01443614-cd74-433a-b99e-2ecdc07bfc25' = 'Allows only prevalent, older, or trusted-list executables to run; blocks low-prevalence/new/untrusted binaries.'
        '5beb7efe-fd9a-4556-801d-275e5ffc04cc' = 'Blocks execution of scripts that exhibit obfuscation (e.g., encoded commands, suspicious patterns).'
        'd3e037e1-3eb8-44c8-a917-57927947596d' = 'Prevents JavaScript/VBScript from launching executables downloaded from the internet.'
        '3b576869-a4ec-4529-8536-b80a7769e899' = 'Prevents Office from creating executable content (EXE/DLL, etc.) on disk.'
        '75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84' = 'Prevents Office processes from injecting code into other processes.'
        '26190899-1602-49e8-8b27-eb1d0a1ce869' = 'Prevents Office communication apps (e.g., Teams/Skype for Business) from launching child processes.'
        'e6db77e5-3df2-4cf1-b95a-636979351e5b' = 'Blocks creation of WMI event subscriptions that are commonly abused for persistence. (Exclusions not supported.)'
        'd1e49aac-8f56-4280-b9ba-993a6d77406c' = 'Blocks processes that are launched via PsExec or WMI remote commands.'
        '33ddedf1-c6e0-47cb-833e-de6133960387' = 'Blocks attempts to reboot the machine into Safe Mode to circumvent protections.'
        'b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4' = 'Blocks unsigned or untrusted executables started from USB/removable media.'
        'c0033c00-d16d-4114-a5a0-dc9b3a7d2ceb' = 'Blocks execution of renamed/copied system tools (imitation "LOLBINs") often used to evade detection.'
        'a8f5898e-1dc8-49a9-9878-85004b8a61e6' = 'Blocks behaviors indicative of server-side webshell file creation.'
        '92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b' = 'Blocks Office macro code from calling Win32 APIs directly.'
        'c1db55ab-c21a-4637-bb3f-a12568109d35' = 'Enables advanced ransomware mitigations and enforcement to reduce encryption impact.'
    }

    function Get-PolicyRecommendation {
        param([string]$Guid, [string]$RuleName, [int]$State)
        switch ($State) {
            0 {
                return "Enable in Block mode. Example (local): Add-MpPreference -AttackSurfaceReductionRules_Ids '$Guid' -AttackSurfaceReductionRules_Actions 1 ; or manage centrally via Intune: Endpoint security > Attack surface reduction > Create policy > set '$RuleName' to Block. In GPO: Computer Config > Admin Templates > Windows Components > Microsoft Defender Antivirus > ASR > set to 'Enabled: Block'."
            }
            2 {
                return "Change ASR from Audit state (2) to Block (1). Example (local): Set-MpPreference -AttackSurfaceReductionRules_Ids '$Guid' -AttackSurfaceReductionRules_Actions 1 ; or set '$RuleName' to Block in your Intune/GPO ASR policy."
            }
            6 {
                return "Change ASR from Warn state (6) to Block (1) to prevent user bypass. Example (local): Set-MpPreference -AttackSurfaceReductionRules_Ids '$Guid' -AttackSurfaceReductionRules_Actions 1 ; or set '$RuleName' to Block in Intune/GPO."
            }
            1 {
                return 'No change required. Verify no conflicting policies (MDM/GPO) and monitor Defender events for blocks to validate protection.'
            }
            default {
                return "Verify policy application and precedence (GPO vs MDM), then set to Block (1) as per baseline. Use: Set-MpPreference -AttackSurfaceReductionRules_Ids '$Guid' -AttackSurfaceReductionRules_Actions 1."
            }
        }
    }

    $ruleName = $asrRules[$normGuid]
    if (-not $ruleName) {
        return [PSCustomObject]@{
            Guid           = $normGuid
            RuleName       = $null
            State          = $null
            Status         = 'Unknown'
            Justification  = 'No matching ASR rule found for the supplied GUID.'
            Details        = 'The provided GUID is not in the known ASR rule map.'
            Recommendation = 'Confirm the GUID is correct and aligns with the current Microsoft ASR matrix.'
        }
    }

    $pref = Get-MpPreference
    $ids = @($pref.AttackSurfaceReductionRules_Ids | ForEach-Object { ($_ -replace '[{}]', '').ToLower() })
    $acts = @($pref.AttackSurfaceReductionRules_Actions)

    $idx = $ids.IndexOf($normGuid)
    if ($idx -lt 0 -or $idx -ge $acts.Count) {
        return [PSCustomObject]@{
            Guid           = $normGuid
            RuleName       = $ruleName
            State          = $null
            Status         = 'Unknown'
            Justification  = 'The GUID is not configured in the current ASR policy on this device.'
            Details        = $asrRuleDetails[$normGuid]
            Recommendation = Get-PolicyRecommendation -Guid $normGuid -RuleName $ruleName -State 0
        }
    }

    $state = [int]$acts[$idx]

    $phrase =
    if ($ruleName -like 'Block *') { $ruleName.Substring(6) }
    elseif ($ruleName -eq 'Use advanced protection against ransomware') { 'advanced ransomware protection' }
    else { $ruleName }

    switch ($state) {
        0 { $status = 'Ineffective'; $just = 'The ASR rule is not configured.' }
        1 { $status = 'Effective'  ; $just = ("{0} is effectively blocked." -f $phrase) }
        2 { $status = 'Ineffective'; $just = ("Defender is auditing {0}, but not actively blocking." -f $phrase) }
        6 { $status = 'Ineffective'; $just = ("A notification to the end user will show, but allows the user to bypass the block on {0}." -f $phrase) }
        Default { $status = 'Unknown'; $just = "Unrecognized ASR state value: $state." }
    }

    if ($normGuid -eq '7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c') {
        switch ($state) {
            0 { $status = 'Ineffective'; $just = 'The ASR Rule is not configured.' }
            1 { $status = 'Effective'  ; $just = 'Adobe Reader is effectively blocked from creating child processes.' }
            2 { $status = 'Ineffective'; $just = "Defender is auditing Adobe Reader's creation of child processes, but not actively blocking." }
            6 { $status = 'Ineffective'; $just = 'A notification to the end-user will show, but permits the end-user to bypass the block.' }
        }
    }

    [PSCustomObject]@{
        Guid           = $normGuid
        RuleName       = $ruleName
        State          = $state
        Status         = $status
        Justification  = $just
        Details        = $asrRuleDetails[$normGuid]
        Recommendation = Get-PolicyRecommendation -Guid $normGuid -RuleName $ruleName -State $state
    }
}

function Get-AsrRuleJustificationAll {
    [CmdletBinding()]
    param(
        [string]$ExportCsv
    )

    $hasMpComputerStatus = Get-Command -Name Get-MpComputerStatus -ErrorAction SilentlyContinue
    $hasMpPreference = Get-Command -Name Get-MpPreference     -ErrorAction SilentlyContinue

    if (-not $hasMpComputerStatus -or -not $hasMpPreference) {
        $results = , ([PSCustomObject]@{
                Guid           = $null
                RuleName       = $null
                State          = $null
                Status         = 'Unknown'
                Justification  = 'Microsoft Defender cmdlets are not available on this system.'
                Details        = 'The Microsoft Defender platform or PowerShell module appears to be missing or disabled.'
                Recommendation = 'Install/enable Microsoft Defender Antivirus or use your AV vendor''s policy interface to audit equivalent protections.'
            })
    }
    else {
        try {
            if ((Get-MpComputerStatus).RealTimeProtectionEnabled -ne $true) {
                $results = , ([PSCustomObject]@{
                        Guid           = $null
                        RuleName       = $null
                        State          = $null
                        Status         = 'Ineffective'
                        Justification  = 'Realtime protection is not enabled.'
                        Details        = 'No ASR policy evaluation performed because real-time protection is disabled.'
                        Recommendation = 'Enable real-time protection: Set-MpPreference -DisableRealtimeMonitoring $false, or configure via Intune/GPO.'
                    })
            }
            else {
                $pref = Get-MpPreference
                $ids = @($pref.AttackSurfaceReductionRules_Ids)
                if (-not $ids) {
                    $results = @()
                }
                else {
                    $results = $ids | ForEach-Object {
                        try { Get-AsrRuleJustification -Guid $_ } catch { }
                    }
                }
            }
        }
        catch {
            $results = , ([PSCustomObject]@{
                    Guid           = $null
                    RuleName       = $null
                    State          = $null
                    Status         = 'Unknown'
                    Justification  = 'An error occurred while collecting ASR data.'
                    Details        = $_.Exception.Message
                    Recommendation = 'Validate Defender health and permissions. Re-run with elevated PowerShell and verify no security product is disabling Defender APIs.'
                })
        }
    }

    if ($ExportCsv) {
        try {
            $folder = Split-Path $ExportCsv
            if (-not (Test-Path $folder)) { New-Item -ItemType Directory -Path $folder -Force | Out-Null }
            $results | Export-Csv -Path $ExportCsv -NoTypeInformation -Encoding UTF8
            #Write-Host "ASR report successfully exported to $ExportCsv" -ForegroundColor Green
        }
        catch {
            Write-Warning "Failed to export ASR to CSV: $($_.Exception.Message)"
        }
    }
    else {
        return $results
    }
}

function Export-InsightVM {
    param(
        $UrlPortKey
    )
    Write-VerboseInfo -InputObject "Collecting InsightVM Data" -Title "Export-InsightVM"
    Write-Host "This will gather and write the csv for InsightVM" -ForegroundColor Red
    $UrlPort = ""
    $ApiKey = ""
    try {
        $UrlPort = ($UrlPortKey -split ",")[0]
    }
    catch {}
    try {
        $ApiKey = ($UrlPortKey -split ",")[1]
    }
    catch {}
    if ([string]::IsNullOrEmpty($UrlPort) -or [string]::IsNullOrEmpty($ApiKey)) {
        Write-Host "InsightVM credentials not found" -ForegroundColor Red
    }

    
    $JsonTestDataFolder = "$PSScriptRoot\JSONTestData"
    $LocationOutput = "$PSScriptRoot"
    # Set the API connection flag.
    $APIConnection = $true  

    if ((IsJSONTestData)) {
        $APIConnection = $false
    }

    # Inform the user that InsightVM data collection and analysis is starting.
    Write-Host -ForegroundColor Cyan "Collecting and analysing InsightVM data."

    # Record the script start time.
    $StartTime = Get-Date


    # Check if API connection should be used.
    If ($APIConnection) {
        # This block is executed when using the API connection instead of JSON file testing.
        # Prompt the user to enter their InsightVM Base64 credentials as a secure string.
        # (In practice, you could replace this with code that reads the URL and key from a metadata file.)
        $Auth = $ApiKey  # Read-Host -Prompt "Enter the InsightVM Base64 credentials:" -AsSecureString

        # Construct the API URL.
        # The URL (with port) should be provided in a way that it matches the expected format.
        $URL = $UrlPort + '/api/3/'
    
        # Create a dictionary to store HTTP headers for the API call.
        $headers = New-Object "System.Collections.Generic.Dictionary[[String],[String]]"
        $headers.Add("Accept", "application/json; charset=UTF-8")
        # Convert the secure string into plain text for the authorization header.
        $headers.Add("Authorization", "Basic $([System.Net.NetworkCredential]::new('', $Auth).Password)")
    }
    Else {
        # If not using an API connection, specify the local path where example JSON data is stored.
        $LocationJSON = $JsonTestDataFolder
    }


    #####################################
    ### GATHER SITE DATA              ###
    #####################################
    If ($APIConnection) {
        $Sites = (Invoke-RestMethod -Uri ($URL + "sites?page=0&size=500") -Method 'GET' -Headers $headers).resources
        $AssetMissingMSPattchesID = (Invoke-RestMethod -Uri ($URL + "asset_groups/8/assets") -Method 'GET' -Headers $headers).resources
    }
    Else {
        $Sites = (Get-content $LocationJSON\Sites.txt | ConvertFrom-Json).resources #This is for testing only. Line above needs to be unremarked.
        $AssetMissingMSPattchesID = @('102', '203', '202') 
    }

    $currentDate = Get-Date

    $SiteCollection = $sites | ForEach-Object {
        [PSCustomObject]@{
            Name         = $_.Name
            Id           = $_.Id
            Assets       = $_.Assets
            LastScanTime = $_.LastScanTime
            dayslastScan = If ($_.LastScanTime) { (New-TimeSpan -Start $_.LastScanTime -End $currentDate).Days }Else { '-1' };
            RiskScore    = $_.RiskScore
            critical     = $_.vulnerabilities.critical
            severe       = $_.vulnerabilities.severe
            moderate     = $_.vulnerabilities.moderate
            total        = $_.vulnerabilities.total
        }
    } | Sort-Object -Property Assets -Descending

    #####################################
    ### GATHER ALL DATA               ###
    #####################################

    # Create a generic list for faster accumulation
    $allRapid7DataList = New-Object System.Collections.Generic.List[object]

    ForEach ($SiteID in $SiteCollection) {
        Write-Host -ForegroundColor Green "Processing $($SiteID.name) ..."

        # Initialize a generic list for assets for this site.
        $AssetsList = New-Object System.Collections.Generic.List[object]
        $Assets_Site = $null

        if ($APIConnection) {        
            # Get the first page (page=0)
            $Assets_Site = Invoke-RestMethod -Uri ("$URL" + "sites/$($SiteID.Id)/assets?page=0&size=500") -Method 'GET' -Headers $headers
        
            # Process assets from the first API call, filtering by LastScan date.
            if ($Assets_Site -and $Assets_Site.resources) {
                foreach ($asset in $Assets_Site.resources) {
                    $lastScan = $null
                    if ($asset.history) {
                        $sortedHistory = $asset.history | Sort-Object version -Descending
                        if ($sortedHistory) {
                            $lastScan = if ($sortedHistory) { Get-Date $sortedHistory[0].date } else { $null }
                            $firstScan = if ($sortedHistory) { Get-Date $sortedHistory[-1].date } else { $null }
                        }
                    }
                    if ($lastScan -ge (Get-Date).AddDays(-7)) {
                        $asset | Add-Member -MemberType NoteProperty -Name "SiteName" -Value $SiteID.Name -Force
                        $asset | Add-Member -MemberType NoteProperty -Name "LastScan" -Value ($lastScan.ToString('yyyy/MM/dd hh:mm:ss')) -Force
                        $asset | Add-Member -MemberType NoteProperty -Name "FirstScan" -Value ($firstScan.ToString('yyyy/MM/dd hh:mm:ss')) -Force
                        $asset | Add-Member -MemberType NoteProperty -Name "MissingPatches" -Value ($AssetMissingMSPattchesID -contains ($asset.id)) -Force
                        $AssetsList.Add($asset)
                    }
                }
            }
        
            # If there are additional pages, loop through them.
            if ($Assets_Site.page.totalPages -gt 1) {
                foreach ($Page in (1..($Assets_Site.page.totalPages - 1))) {
                    $PageResult = Invoke-RestMethod -Uri ("$URL" + "sites/$($SiteID.Id)/assets?page=$Page&size=500") -Method 'GET' -Headers $headers
                    foreach ($asset in $PageResult.resources) {
                        $lastScan = $null
                        if ($asset.history) {
                            $sortedHistory = $asset.history | Sort-Object version -Descending
                            if ($sortedHistory) {
                                $lastScan = if ($sortedHistory) { Get-Date $sortedHistory[0].date } else { $null }
                                $firstScan = if ($sortedHistory) { Get-Date $sortedHistory[-1].date } else { $null }
                            }
                        }
                        if ($lastScan -ge (Get-Date).AddDays(-7)) {
                            $asset | Add-Member -MemberType NoteProperty -Name "SiteName" -Value $SiteID.Name -Force
                            $asset | Add-Member -MemberType NoteProperty -Name "LastScan" -Value ($lastScan.ToString('yyyy/MM/dd hh:mm:ss')) -Force
                            $asset | Add-Member -MemberType NoteProperty -Name "FirstScan" -Value ($firstScan.ToString('yyyy/MM/dd hh:mm:ss')) -Force
                            $asset | Add-Member -MemberType NoteProperty -Name "MissingPatches" -Value ($AssetMissingMSPattchesID -contains ($asset.id)) -Force
                            $AssetsList.Add($asset)
                        }
                    }
                }
            }
        }
        else {
            # For testing purposes, get the assets from text files.
            if ($SiteID.id -eq '101') {
                $Assets_Site = Get-Content "$LocationJSON\Assets1.txt" | ConvertFrom-Json
            }
            elseif ($SiteID.id -eq '102') {
                $Assets_Site = Get-Content "$LocationJSON\Assets2.txt" | ConvertFrom-Json
            }
            # Process assets from the file
            if ($Assets_Site -and $Assets_Site.resources) {
                foreach ($asset in $Assets_Site.resources) {
                    $lastScan = $null
                    if ($asset.history) {
                        $sortedHistory = $asset.history | Sort-Object version -Descending
                        if ($sortedHistory) {
                            $lastScan = if ($sortedHistory) { Get-Date $sortedHistory[0].date } else { $null }
                            $firstScan = if ($sortedHistory) { Get-Date $sortedHistory[-1].date } else { $null }
                        }
                    }
                    if ($lastScan -ge (Get-Date).AddDays(-7)) {
                        $asset | Add-Member -MemberType NoteProperty -Name "SiteName" -Value $SiteID.Name -Force
                        $asset | Add-Member -MemberType NoteProperty -Name "LastScan" -Value ($lastScan.ToString('yyyy/MM/dd hh:mm:ss')) -Force
                        $asset | Add-Member -MemberType NoteProperty -Name "FirstScan" -Value ($firstScan.ToString('yyyy/MM/dd hh:mm:ss')) -Force
                        $asset | Add-Member -MemberType NoteProperty -Name "MissingPatches" -Value ($AssetMissingMSPattchesID -contains ($asset.id)) -Force
                        $AssetsList.Add($asset)
                    }
                }
            }
        }
    
        # Build the result object for this site.
        $Result = [PSCustomObject]@{
            SiteName   = $SiteID.Name
            SiteID     = $SiteID.Id
            Site       = $SiteID
            Assets     = $AssetsList.ToArray()
            AssetCount = $AssetsList.Count
        }
    
        # Add this result to our master list.
        $allRapid7DataList.Add($Result)
    }

    # Convert the list to an array.
    $AllRapid7Data = $allRapid7DataList.ToArray()

    #####################################
    ### GATHER ALL OBSOLETE SOFTWARE  ###
    #####################################
    #If ($APIConnection){}Else{}

    If ($APIConnection) {
        $VulnerabilityCat = (Invoke-RestMethod -Uri ($URL + "vulnerability_categories?page=0&size=500") -Method 'GET' -Headers $headers)
        $ObsoleteSoftware = (Invoke-RestMethod -Uri ($URL + "vulnerability_categories/$(($VulnerabilityCat.resources | Where-Object name -eq 'Obsolete Software').id)/vulnerabilities?page=0&size=500") -Method 'GET' -Headers $headers).resources
        #The following line in unnessasary for the script at the moment and has been remarked.
        $ObsoleteOS = (Invoke-RestMethod -Uri ($URL + "vulnerability_categories/$(($VulnerabilityCat.resources | Where-Object name -eq 'obsolete OS').id)/vulnerabilities?page=0&size=500") -Method 'GET' -Headers $headers).resources
    }
    Else {
        $VulnerabilityCat = (Get-content $LocationJSON\VulnerabilityCat.txt | ConvertFrom-Json)
        $ObsoleteSoftware = (Get-content $LocationJSON\ObsoleteSoftware.txt | ConvertFrom-Json).resources
        $ObsoleteOS = @('windows-11-obsolete', 'windows-xp-obsolete', 'windows-vista-obsolete', 'ubuntu-obsolete-version')
    }
    # Build a lookup hashtable for assets using their ID as key.
    $assetLookup = @{}
    foreach ($asset in $AllRapid7Data.assets) {
        $assetLookup[$asset.id] = $asset
    }

    $AllObsolete = @()
    Write-Host -ForegroundColor Cyan "Analysing obsolete software."

    foreach ($Software in $ObsoleteSoftware) {
        Write-Host -ForegroundColor Green "Processing $Software"
    
        if ($APIConnection) {
            $response = Invoke-RestMethod -Uri ($URL + "vulnerabilities/$Software/assets?page=0&size=500") -Method 'GET' -Headers $headers
            $VulnerabilityItems = $response.resources
        }
        else {
            switch ($Software) {
                'vmware-player-obsolete' { $VulnerabilityItems = (Get-Content "$LocationJSON\VulnerabilityItems1.txt" | ConvertFrom-Json).resources }
                'microsoft-dotnet-obsolete' { $VulnerabilityItems = (Get-Content "$LocationJSON\VulnerabilityItems2.txt" | ConvertFrom-Json).resources }
                default { $VulnerabilityItems = @() }
            }
        }

        # Use .NET lists for fast appending
        $Assetlist = New-Object System.Collections.Generic.List[string]
        $Assetlist2 = New-Object System.Collections.Generic.List[string]

        foreach ($VulnerabilityItem in $VulnerabilityItems) {
            if ($assetLookup.ContainsKey($VulnerabilityItem)) {
                $asset = $assetLookup[$VulnerabilityItem]
                $Assetlist.Add($asset.hostname)
                $Assetlist2.Add($asset.ip)
            }
        }

        if ($Assetlist2.Count -gt 0) {
            $result = [pscustomobject]@{
                "Software Name" = $Software -replace '-', ' '
                "Asset Count"   = $Assetlist.Count
                Hostnames       = $Assetlist.ToArray()
                Ip              = $Assetlist2.ToArray()
            }
            Write-Host "`t`t $($Assetlist.Count) found"
            $AllObsolete += $result
        }
    }

    $AllUnsupportedOS = @()
    Write-Host -ForegroundColor Cyan "Analysing obsolete Operating Systems."


    foreach ($Software in $ObsoleteOS) {
        Write-Host -ForegroundColor Green "Processing $Software"
    
        if ($APIConnection) {
            $response = Invoke-RestMethod -Uri ($URL + "vulnerabilities/$Software/assets?page=0&size=500") -Method 'GET' -Headers $headers
            $VulnerabilityItems = $response.resources
        }
        else {
            switch ($Software) {
                'windows-11-obsolete' { $VulnerabilityItems = (Get-Content "$LocationJSON\VulnerabilityItems1.txt" | ConvertFrom-Json).resources }
                'ubuntu-obsolete-version' { $VulnerabilityItems = (Get-Content "$LocationJSON\VulnerabilityItems2.txt" | ConvertFrom-Json).resources }
                default { $VulnerabilityItems = @() }
            }
        }

        # Use .NET lists for fast appending
        $Assetlist = New-Object System.Collections.Generic.List[string]
        $Assetlist2 = New-Object System.Collections.Generic.List[string]

        foreach ($VulnerabilityItem in $VulnerabilityItems) {
            if ($assetLookup.ContainsKey($VulnerabilityItem)) {
                $asset = $assetLookup[$VulnerabilityItem]
                $Assetlist.Add($asset.hostname)
                $Assetlist2.Add($asset.ip)
            }
        }

        if ($Assetlist2.Count -gt 0) {
            $result = [pscustomobject]@{
                "Software Name" = $Software -replace '-', ' '
                "Asset Count"   = $Assetlist.Count
                Hostnames       = $Assetlist.ToArray()
                Ip              = $Assetlist2.ToArray()
            }
            Write-Host "`t`t $($Assetlist.Count) found"
            $AllUnsupportedOS += $result
        }
    }

    # $AllObsolete now contains the results.
    # $AllUnsupportedOS now contains the results.

    <#$AllObsolete | select "Software Name", "Asset Count" | Export-csv -Path C:\Data\Output\AllObsolete.csv -NoTypeInformation
Remove-Variable VulnerabilityCat
Remove-Variable ObsoleteSoftware
Remove-Variable ObsoleteOS
Remove-Variable AllObsolete #>

    Write-host -ForegroundColor Cyan "Exporting Data."
    Write-host -ForegroundColor Green "Exporting Site Data"
    $AllRapid7Data.site | Export-Csv -Path ($LocationOutput + '\InsightVM_Sites.csv') -NoTypeInformation
    Write-VerboseInfo -InputObject "$($AllRapid7Data.site | Select-Object -First 10)" -Title "Export-InsightVM - AllRapid7Data.site"
    #$DeviceCount = ($AllRapid7Data.assets.hostname | Select -Unique).count
    #"Servers missing Microsoft Patches $($AssetMissingMSPattchesAssets.count) of $DeviceCount --- " + $([math]::Round($($AssetMissingMSPattchesAssets.count) / $DeviceCount * 100,2)) + "%" | Out-file C:\Data\Output\ServersRequireMSPatches.txt

    Write-host -ForegroundColor Green "Exporting Asset Data"
    $Assets = $AllRapid7Data.assets | ForEach-Object {
        # Sort the history once per asset
        $sortedHistory = $_.history | Sort-Object version -Descending

        # Create a new object with desired properties
        [PSCustomObject]@{
            hostName       = $_.hostName
            ip             = $_.ip
            os             = $_.os
            riskScore      = $_.riskScore
            Sitename       = $_.Sitename
            FirstScan      = $_.FirstScan
            LastScan       = $_.LastScan
            MissingPatches = $_.MissingPatches
            critical       = $_.vulnerabilities.critical
            severe         = $_.vulnerabilities.severe
            moderate       = $_.vulnerabilities.moderate
            total          = $_.vulnerabilities.total
        }
    } | Sort-Object LastScan -Descending 
    $Assets  | Export-Csv -Path ($LocationOutput + '\InsightVM_Assets.csv') -NoTypeInformation
    
    Write-VerboseInfo -InputObject "$($Assets | Select-Object -First 10 | Out-String)" -Title "Export-InsightVM - InsightVM_Assets"

    Write-host -ForegroundColor Green "Exporting Obsolete Software Data"
    $AllObsolete.GetEnumerator() | Select-Object "Software Name", "Asset Count", @{Name = "Hostnames"; Expression = { [string]::join("`n", ($_.Hostnames)) } }, @{Name = "Ip"; Expression = { [string]::join("`n", ($_.Ip)) } } | Export-Csv -Path ($LocationOutput + '\InsightVM_Obsolete.csv') -NoTypeInformation
    $obsolete = $AllObsolete.GetEnumerator() | Select-Object "Software Name", "Asset Count", @{Name = "Hostnames"; Expression = { [string]::join("`n", ($_.Hostnames)) } }, @{Name = "Ip"; Expression = { [string]::join("`n", ($_.Ip)) } }
    Write-VerboseInfo -InputObject "$($obsolete | Select-Object -First 10)" -Title "Export-InsightVM - InsightVM_Obsolete"
    Remove-Variable AllObsolete

    Write-host -ForegroundColor Green "Exporting Unsupported OS Data"
    $AllUnsupportedOS.GetEnumerator() | Select-Object "Software Name", "Asset Count", @{Name = "Hostnames"; Expression = { [string]::join("`n", ($_.Hostnames)) } }, @{Name = "Ip"; Expression = { [string]::join("`n", ($_.Ip)) } } | Export-Csv -Path ($LocationOutput + '\InsightVM_UnsupportedOS.csv') -NoTypeInformation
    $unsupported = $AllUnsupportedOS.GetEnumerator() | Select-Object "Software Name", "Asset Count", @{Name = "Hostnames"; Expression = { [string]::join("`n", ($_.Hostnames)) } }, @{Name = "Ip"; Expression = { [string]::join("`n", ($_.Ip)) } }
    Write-VerboseInfo -InputObject "$($unsupported | Select-Object -First 10 | Out-String)" -Title "Export-InsightVM - InsightVM_UnsupportedOS"
    Remove-Variable AllUnsupportedOS

    Write-Host -ForegroundColor Green "Exporting Complete Software Data"


    # Initialize our collections.
    $softwareList = New-Object System.Collections.Generic.List[object]
    $latestVersionMap = @{}

    # Determine total number of assets for progress tracking.
    $assetCount = $AllRapid7Data.assets.Count
    $i = 0

    # First pass: Build the flat list AND update the latest version map.
    foreach ($asset in $AllRapid7Data.assets) {
        $i++
        Write-Progress -Activity "Processing Assets" -Status "Processing asset $i of $assetCount" -PercentComplete (($i / $assetCount) * 100)
        if ($asset.software) {
            # Use the existing LastScan property.
            $lastScan = $asset.LastScan
            foreach ($software in $asset.software) {
                $prodName = if ($software.product) { $software.product.Trim() } else { "" }
                if ([string]::IsNullOrEmpty($prodName)) { continue }

                try {
                    If ([string]::IsNullOrEmpty($software.version)) { $parsedVersion = [Version]"0.0.0.0" }Else { $parsedVersion = [Version]$software.version }
                
                }
                catch {
                    continue  # Skip items that can't be parsed as a Version object.
                }

                # Update the latest version map for this product.
                if ($latestVersionMap.ContainsKey($prodName)) {
                    if ($parsedVersion.CompareTo($latestVersionMap[$prodName]) -gt 0) {
                        $latestVersionMap[$prodName] = $parsedVersion
                    }
                }
                else {
                    $latestVersionMap[$prodName] = $parsedVersion
                }

                # Add the software record, including the parsed version for later use.
                $softwareList.Add([PSCustomObject]@{
                        ComputerName     = $asset.hostName
                        LastScan         = $lastScan
                        ProductName      = $prodName
                        ProductPublisher = $software.vendor
                        ProductVersion   = $software.version
                        ParsedVersion    = $parsedVersion
                    })
            }
        }
    }
    $softwareList = $softwareList.ToArray()

    # Second pass: Add the 'Outdated' flag for each software record.
    $softwareCount = $softwareList.Count
    $j = 0
    foreach ($item in $softwareList) {
        $j++
        Write-Progress -Activity "Adding Outdated Flags" -Status "Processing item $j of $softwareCount" -PercentComplete (($j / $softwareCount) * 100)
        $name = $item.ProductName
        $current = $item.ParsedVersion
        $latest = $latestVersionMap[$name]
        $isOutdated = $latest -and ($current.CompareTo($latest) -lt 0)
        $item | Add-Member -MemberType NoteProperty -Name "Outdated" -Value $isOutdated -Force
    }

    # (Optional) Remove the temporary ParsedVersion property.
    $softwareList | ForEach-Object { $_.PSObject.Properties.Remove("ParsedVersion") }



    # --- Export the software list ---
    $exportPath = Join-Path $LocationOutput "InsightVM_SoftwareInventory.csv" #'AllsoftwareList.csv'
    $softwareList | Export-Csv -Path $exportPath -NoTypeInformation
    Write-VerboseInfo -InputObject "$($softwareList | Select-Object -First 10 | Out-String)" -Title "Export-InsightVM - InsightVM_SoftwareInventory"

    $exportPath = Join-Path $LocationOutput 'InsightVM_latestVersionMap.csv'
    $latestVersionMap.GetEnumerator() | 
    Select-Object @{Name = 'ProductName'; Expression = { $_.Name } },
    @{Name = 'LatestVersion'; Expression = { $_.Value } } |
    Export-Csv -Path $exportPath -NoTypeInformation
    
    $softwareListMap = $latestVersionMap.GetEnumerator() | Select-Object @{Name = 'ProductName'; Expression = { $_.Name } }, @{Name = 'LatestVersion'; Expression = { $_.Value } }
    Write-VerboseInfo -InputObject "$($softwareListMap | Select-Object -First 10 | Out-String)" -Title "Export-InsightVM - InsightVM_latestVersionMap"

    # --- Clean up ---
    Remove-Variable softwareList
    Remove-Variable AllRapid7Data

    Write-Host "`nTime Elapsed: $(Get-ExecutionTime ($StartTime))" -ForegroundColor Green 


}

Function Export-CMSoftware ([String]$ConfigurationManagerModule) {
    Write-VerboseInfo -InputObject "Collecting ConfigMgr Data" -Title "Export-CMSoftware"
    Try {
        Import-Module -Name "$ConfigurationManagerModule" -Global -ErrorAction Stop
        $SiteCode = (Get-PSDrive -PSProvider CMSite).Name
        Set-Location -Path "$SiteCode`:\"
    }
    Catch {
        Write-Host 'An instance of Configuration Manager was not found.' -ForegroundColor Red
        return
    }

    $Query = @'
    select SMS_R_System.Name,
    SMS_R_System.Active,
    SMS_R_System.AgentTime,
    SMS_R_System.LastLogonTimeStamp,
    SMS_G_System_ADD_REMOVE_PROGRAMS.DisplayName,
    SMS_G_System_ADD_REMOVE_PROGRAMS.Publisher,
    SMS_G_System_ADD_REMOVE_PROGRAMS.InstallDate,
    SMS_G_System_ADD_REMOVE_PROGRAMS.Version
    from SMS_R_System
    inner join SMS_G_System_ADD_REMOVE_PROGRAMS on SMS_G_System_ADD_REMOVE_PROGRAMS.ResourceId = SMS_R_System.ResourceId
'@

    $Query64 = @'
    select SMS_R_System.Name,
    SMS_R_System.Active,
    SMS_R_System.AgentTime,
    SMS_R_System.LastLogonTimeStamp,
    SMS_G_System_ADD_REMOVE_PROGRAMS_64.Publisher,
    SMS_G_System_ADD_REMOVE_PROGRAMS_64.InstallDate,
    SMS_G_System_ADD_REMOVE_PROGRAMS_64.Version,
    SMS_G_System_ADD_REMOVE_PROGRAMS_64.DisplayName
    from SMS_R_System
    inner join SMS_G_System_ADD_REMOVE_PROGRAMS_64 on SMS_G_System_ADD_REMOVE_PROGRAMS_64.ResourceId = SMS_R_System.ResourceId
'@

    $SoftwareList = @()
    $SoftwareList += Invoke-CMWmiQuery -Query $Query -Option Lazy |
    Foreach-Object -Process {
        $DateData = $_.SMS_G_System_ADD_REMOVE_PROGRAMS.InstallDate
        If ($DateData.length -eq 8 -and $DateData.Substring(0, 2) -eq '20') { $DateData = Get-Date ($DateData.Substring(0, 4) + '-' + $DateData.Substring(4, 2) + '-' + $DateData.Substring(6, 2)) -Format "yyyy-MM-dd" }
        If (![string]::IsNullOrEmpty($DateData)) {
            Try {
                $Tempdate = Get-date ($DateData) #Test date.
            }
            Catch {
                $OriginalDateData = $DateData
                If ($DateData -match '/') { $DateData = Get-Date ($DateData) -Format "yyyy-MM-dd" }           
                IF ($DateData -Match "AEDT") { $DateData = $DateData.Replace(' AEDT', '') }
                IF ($DateData -Match "AEST") { $DateData = $DateData.Replace(' AEST', '') }
                IF ($DateData -Match "EST") { $DateData = $DateData.Replace(' EST', '') }
                    
                If ($($DateData.Substring($DateData.Length - 4, 4)) -match '^(19|20)[0-9]{2}') {
                    $YearData = $($DateData.Substring($DateData.Length - 4, 4))
                    $DateData = "$YearData " + ($DateData.Replace(" $YearData", ''))
                }
                Else {
                        
                }

                Try {
                    $DateData = Get-Date ($DateData) -Format "yyyy-MM-dd"
                }
                Catch {
                    $DateData = $OriginalDateData
                }
            }
        }

        [pscustomobject]@{
            ComputerName       = $_.SMS_R_System.Name
            ProductName        = $_.SMS_G_System_ADD_REMOVE_PROGRAMS.DisplayName
            ProductPublisher   = $_.SMS_G_System_ADD_REMOVE_PROGRAMS.Publisher
            ProductVersion     = $_.SMS_G_System_ADD_REMOVE_PROGRAMS.Version
            InstallDate        = $DateData
            AgentTime          = ($_.SMS_R_System.AgentTime | Select-Object -First 1)
            LastLogonTimeStamp = $_.SMS_R_System.LastLogonTimeStamp
            Architecture       = "32"
            DeviceActive       = $_.SMS_R_System.Active
        }
    }
    Write-VerboseInfo -InputObject "$($SoftwareList | Select-Object -First 10 | Out-String)" -Title "Export-CMSoftware - ConfigMgr_SoftwareInventory32"
    $SoftwareList | Export-csv -Path "$PSScriptRoot\ConfigMgr_SoftwareInventory32.csv" -NoTypeInformation

    $SoftwareList64 = @()
    $SoftwareList64 += Invoke-CMWmiQuery -Query $Query64 -Option Lazy |
    Foreach-Object -Process {
        $DateData = $_.SMS_G_System_ADD_REMOVE_PROGRAMS_64.InstallDate
        If ($DateData.length -eq 8 -and $DateData.Substring(0, 2) -eq '20') { $DateData = Get-Date ($DateData.Substring(0, 4) + '-' + $DateData.Substring(4, 2) + '-' + $DateData.Substring(6, 2)) -Format "yyyy-MM-dd" }
        If (![string]::IsNullOrEmpty($DateData)) {
            Try {
                $Tempdate = Get-date ($DateData) #Test date.
            }
            Catch {
                $OriginalDateData = $DateData
                If ($DateData -match '/') { $DateData = Get-Date ($DateData) -Format "yyyy-MM-dd" }           
                IF ($DateData -Match "AEDT") { $DateData = $DateData.Replace(' AEDT', '') }
                IF ($DateData -Match "AEST") { $DateData = $DateData.Replace(' AEST', '') }
                IF ($DateData -Match "EST") { $DateData = $DateData.Replace(' EST', '') }
                    
                If ($($DateData.Substring($DateData.Length - 4, 4)) -match '^(19|20)[0-9]{2}') {
                    $YearData = $($DateData.Substring($DateData.Length - 4, 4))
                    $DateData = "$YearData " + ($DateData.Replace(" $YearData", ''))
                }
                Else {
                        
                }

                Try {
                    $DateData = Get-Date ($DateData) -Format "yyyy-MM-dd"
                }
                Catch {
                    $DateData = $OriginalDateData
                }
            }
        }

        [pscustomobject]@{
            ComputerName       = $_.SMS_R_System.Name
            ProductName        = $_.SMS_G_System_ADD_REMOVE_PROGRAMS_64.DisplayName
            ProductPublisher   = $_.SMS_G_System_ADD_REMOVE_PROGRAMS_64.Publisher
            ProductVersion     = $_.SMS_G_System_ADD_REMOVE_PROGRAMS_64.Version
            InstallDate        = $DateData
            AgentTime          = ($_.SMS_R_System.AgentTime | Select-Object -First 1)
            LastLogonTimeStamp = $_.SMS_R_System.LastLogonTimeStamp
            Architecture       = "64"
            DeviceActive       = $_.SMS_R_System.Active
        }
    }
    $SoftwareList64 | Export-csv -Path "$PSScriptRoot\ConfigMgr_CMSoftwareInventory64.csv" -NoTypeInformation
    Write-VerboseInfo -InputObject "$($SoftwareList64 | Select-Object -First 10 | Out-String)" -Title "Export-CMSoftware - ConfigMgr_CMSoftwareInventory64"
}



#@note Test-Collection-CMSoftware
function Test-Collection-CMSoftware {
    if (!($global:GlobalBoundParameters.ContainsKey('ConfigMgr'))) {
        return
    }
    #Export-CMSoftware -ConfigurationManagerModule 'C:\Program Files (x86)\Microsoft Endpoint Manager\AdminConsole\bin\ConfigurationManager.psd1'
    Export-CMSoftware -ConfigurationManagerModule $ConfigMgr
    if ($Global:IsUsingDefaultControls -and ($global:GlobalBoundParameters.ContainsKey('ConfigMgr'))) {
        Get-GeneralArtifacts-OutputImage-Verbose
        exit
    }
}

#@note Test-Collection-InsightVM
function Test-Collection-InsightVM {
    if (!($global:GlobalBoundParameters.ContainsKey('InsightVM'))) {
        return
    }
    Export-InsightVM -UrlPortKey $InsightVM
    if ($Global:IsUsingDefaultControls -and ($global:GlobalBoundParameters.ContainsKey('InsightVM'))) {
        Get-GeneralArtifacts-OutputImage-Verbose
        exit
    }
}


#@note Write-ReportsHtml-Ingestion
function Write-ReportsHtml-Ingestion {
    param (
    )

    <# 
    Script: Generate-DynamicHTMLReport.ps1
    Description: 
      • Reads CSV files (named as <DataSource>_<Function><Architecture>.csv) from $PSScriptRoot.
      • Merges 32‑bit and 64‑bit records for the same function.
      • Calculates outdated software by comparing versions.
      • Produces an interactive HTML report per datasource that includes:
           – A Summary tab with:
                • A header row with the report title and a small Compliance Pie Chart.
                • A row with the Top 20 Outdated Software table (with an extra Percentage column) on the left and a Deployment Bar Chart on the right.
                • A row with the Top 10 Recently Installed Software table on the left and a Recent Installs Line Chart on the right.
           – A full "SoftwareInventory" tab that lists all records (with Outdated rows highlighted red).
           • Additional tabs for any other CSV file (e.g. InsightVM_Assets.csv) with dynamic headers.
      • Uses DataTables (search, sorting, paging, export buttons) and Chart.js.
      • The sidebar is fixed on the left while the main content uses 100% of the remaining space.
    Requirements: PowerShell 5.1
#>

    # ---------------------------
    # FUNCTION: Import-CSVData
    # ---------------------------
    function Import-CSVData {
        [OutputType([hashtable])]
        param()
        $CsvDataSource = $PSScriptRoot
        $csvFiles = Get-ChildItem -Path $CsvDataSource -Filter '*.csv' -File
        if (-not $csvFiles) {
            Write-Host "No CSV files found in $CsvDataSource. Exiting."
            return @{ }
        }
    
        # Hashtable: Key = DataSource, Value = Hashtable (Key = Function, Value = array of records)
        $dataBySource = @{ }
        foreach ($file in $csvFiles) {
            $baseName = [System.IO.Path]::GetFileNameWithoutExtension($file.Name)
            # Modified regex to make the function (and optional architecture) optional.
            if ($baseName -match '^([^_]+)(?:_([^_]+))?$') {
                $dataSource = $Matches[1]
                $funcWithArch = if ($Matches[2]) { $Matches[2] } else { "General" }
            }
            else {
                # If no underscore exists, assume entire filename as datasource with a default function.
                $dataSource = $baseName
                $funcWithArch = "General"
            }
        
            $functionName = $funcWithArch
            if ($funcWithArch -match '^(.+?)(32|64)$') {
                $functionName = $Matches[1]
            }
        
            if (-not $dataBySource.ContainsKey($dataSource)) {
                $dataBySource[$dataSource] = @{ }
            }
            $functions = $dataBySource[$dataSource]
            $data = Import-Csv -Path $file.FullName
            # If the file name ends with 32 or 64, add Architecture. Otherwise, leave it out.
            if ($funcWithArch -match '(32|64)$') {
                $arch = $Matches[1]
                foreach ($entry in $data) {
                    $entry | Add-Member -NotePropertyName "Architecture" -NotePropertyValue $arch -Force
                }
            }
        
            if ($functions.ContainsKey($functionName)) {
                $functions[$functionName] += $data
            }
            else {
                $functions[$functionName] = $data
            }
        }
        return $dataBySource
    }

    # ---------------------------
    # FUNCTION: Get-LatestVersionMap
    # ---------------------------
    function Get-LatestVersionMap {
        [OutputType([hashtable])]
        param(
            [Parameter(Mandatory)]
            [System.Collections.IEnumerable]$SoftwareRecords
        )
        $latestVersionMap = @{ }
        foreach ($item in $SoftwareRecords) {
            $name = $item.ProductName
            if (-not $name) { continue }
            try {
                $versionObj = [Version]$($item.ProductVersion)
            }
            catch { continue }
            if ($latestVersionMap.ContainsKey($name)) {
                if ($versionObj -gt $latestVersionMap[$name]) {
                    $latestVersionMap[$name] = $versionObj
                }
            }
            else {
                $latestVersionMap[$name] = $versionObj
            }
        }
        return $latestVersionMap
    }

    # ---------------------------
    # FUNCTION: Flag-OutdatedSoftware
    # ---------------------------
    function Flag-OutdatedSoftware {
        param(
            [Parameter(Mandatory)]
            [System.Collections.IEnumerable]$SoftwareRecords,
            [Parameter(Mandatory)]
            [hashtable]$LatestVersionMap
        )
        foreach ($item in $SoftwareRecords) {
            $isOutdated = $true
            try {
                $currentVersion = [Version]$($item.ProductVersion)
                if ($LatestVersionMap.ContainsKey($item.ProductName)) {
                    if ($currentVersion -ge $LatestVersionMap[$item.ProductName]) {
                        $isOutdated = $false
                    }
                }
            }
            catch { $isOutdated = $true }
            $item | Add-Member -NotePropertyName "Outdated" -NotePropertyValue $isOutdated -Force
        }
    }

    # ---------------------------
    # FUNCTION: Generate-HTMLReport
    # ---------------------------
    function Generate-HTMLReport {
        [OutputType([string])]
        param(
            [string]$DataSourceName,
            [hashtable]$Data  # Keys: function names, Values: array of records
        )

        # Helper function to encode HTML special characters and convert newlines to <br>.
        function Encode-Html([string]$text) {
            if ($null -eq $text) { return "" }
            # First, encode HTML special characters.
            $encoded = $text -replace '&', '&amp;' -replace '<', '&lt;' -replace '>', '&gt;' -replace '"', '&quot;'
            # Then, replace newlines with <br>.
            $encoded = $encoded -replace "(\r\n|\n|\r)", "<br>"
            return $encoded
        }
    
        # Ensure "SoftwareInventory" exists.
        if (-not $Data.ContainsKey("SoftwareInventory")) {
            $Data["SoftwareInventory"] = @()
        }
    
        # Force tab order to include "Summary" and "SoftwareInventory".
        $tabOrder = @("Summary", "SoftwareInventory")
        foreach ($key in $Data.Keys) {
            if ($key -ne "SoftwareInventory" -and $key -ne "Summary") {
                $tabOrder += $key
            }
        }
    
        # --- Build dynamic data for the Summary tab ---
        if ($Data["SoftwareInventory"].Count -gt 0) {
            $softwareRecords = $Data["SoftwareInventory"]
            $versionMap = Get-LatestVersionMap -SoftwareRecords $softwareRecords
            Flag-OutdatedSoftware -SoftwareRecords $softwareRecords -LatestVersionMap $versionMap

            $totalRecords = $softwareRecords.Count
            $outdatedRecords = $softwareRecords | Where-Object { $_.Outdated -eq $true }
            $outdatedCount = $outdatedRecords.Count
            $compliancePercent = if ($totalRecords -gt 0) { [math]::Round((($totalRecords - $outdatedCount) / $totalRecords * 100), 1) } else { 0 }

            # Build Top 20 Outdated Software table rows with a Percentage column.
            $top20Outdated = $outdatedRecords | Group-Object -Property ProductName | Sort-Object Count -Descending | Select-Object -First 20
            $top20Rows = ""
            foreach ($grp in $top20Outdated) {
                $totalForProduct = ($softwareRecords | Where-Object { $_.ProductName -eq $grp.Name }).Count
                $compliantForProduct = $totalForProduct - $grp.Count
                $pct = if ($totalForProduct -gt 0) { "{0:N2}%" -f (($compliantForProduct / $totalForProduct) * 100) } else { "0%" }
                $prod = Encode-Html $grp.Name
                $count = $grp.Count
                $top20Rows += "                            <tr><td>$prod</td><td>$count</td><td>$pct</td></tr>`n"
            }
        
            # Build Top 10 Recently Installed Software table rows.
            $recentSoftware = $softwareRecords | Where-Object { $_.InstallDate }
            $sortedRecent = $recentSoftware | Sort-Object {
                try { [datetime]::ParseExact($_.InstallDate, 'dd/MM/yyyy', $null) }
                catch { [datetime]::MinValue }
            } -Descending
            $top10Recent = $sortedRecent | Select-Object -First 10
            $top10Rows = ""
            foreach ($item in $top10Recent) {
                $comp = Encode-Html $item.ComputerName
                $prod = Encode-Html $item.ProductName
                $date = Encode-Html $item.InstallDate
                $top10Rows += "                            <tr><td>$comp</td><td>$prod</td><td>$date</td></tr>`n"
            }
        
            # Build Software Deployment Count table rows.
            $deploymentCount = $softwareRecords | Where-Object { $_.ProductName -and $_.ProductVersion } |
            Group-Object -Property ProductName, ProductPublisher, ProductVersion |
            Sort-Object Count -Descending
            $deployRows = ""
            foreach ($grp in $deploymentCount) {
                $keyArr = $grp.Name.Split(',')
                $prodName = Encode-Html $keyArr[0].Trim()
                $prodPub = Encode-Html $keyArr[1].Trim()
                $prodVer = Encode-Html $keyArr[2].Trim()
                $cnt = $grp.Count
                $deployRows += "                            <tr><td>$prodName</td><td>$prodPub</td><td>$prodVer</td><td>$cnt</td></tr>`n"
            }
        
            # Build dynamic chart data for the deployment bar chart (top 10 groups).
            $topDeployment = $top20Outdated | Select-Object -First 10
            $chartLabels = ($topDeployment | ForEach-Object { "'" + ($_.Name -replace "'", "\\'") + "'" }) -join ", "
            $chartValues = ($topDeployment | ForEach-Object { $_.Count }) -join ", "
        
            # For the Top 10 Recent Installs line chart, group by InstallDate.
            $lineData = @{ }
            foreach ($item in $top10Recent) {
                $date = $item.InstallDate.Trim()
                if ($lineData.ContainsKey($date)) { 
                    $lineData[$date]++ 
                }
                else { 
                    $lineData[$date] = 1 
                }
            }
            $sortedLineDates = $lineData.Keys | Sort-Object { [datetime]::ParseExact($_, 'dd/MM/yyyy', $null) }
            $lineLabels = ($sortedLineDates | ForEach-Object { "'" + $_ + "'" }) -join ", "
            $lineValues = ($sortedLineDates | ForEach-Object { $lineData[$_] }) -join ", "

            # --------------------------------------------------------------------
            # NEW: Build a small "Browser Compliance" table for Edge, Chrome, Firefox, Acrobat, and Office
            # --------------------------------------------------------------------
            $browsers = @("Edge", "Chrome", "Firefox", "Acrobat", "Office")

            # Initialize counters for each browser product
            $browserCompliant = @{}
            $browserNonCompliant = @{}
            foreach ($b in $browsers) {
                $browserCompliant[$b] = 0
                $browserNonCompliant[$b] = 0
            }

            # Tally compliance vs. non-compliance for each product based on -like matching (case-insensitive)
            foreach ($item in $softwareRecords) {
                foreach ($browser in $browsers) {
                    if ($item.ProductName -ilike "*$browser*") {
                        if ($item.Outdated -eq $true) {
                            $browserNonCompliant[$browser]++
                        }
                        else {
                            $browserCompliant[$browser]++
                        }
                    }
                }
            }

            # Compute total & percentage for each product
            $browserTotal = @{}
            $browserPct = @{}
            foreach ($b in $browsers) {
                $c = $browserCompliant[$b]
                $n = $browserNonCompliant[$b]
                $t = $c + $n
                $browserTotal[$b] = $t
                if ($t -gt 0) {
                    $pct = [math]::Round(($c / $t * 100), 0)
                }
                else {
                    $pct = 0
                }
                $browserPct[$b] = $pct
            }

            # Build the HTML for the small table (not a data-table, so no search/paging).
            $browserTableHtml = @"
<div style='padding:20px;'>
  <table id='table-browser-stats' class='table table-excel' style='width:100%; border-collapse: collapse;'>
      <thead>
          <tr>
              <th>Data</th>
              <th>Edge</th>
              <th>Chrome</th>
              <th>Firefox</th>
              <th>Acrobat</th>
              <th>Office</th>
          </tr>
      </thead>
      <tbody>
          <tr>
              <td>Compliant</td>
              <td>$($browserCompliant["Edge"])</td>
              <td>$($browserCompliant["Chrome"])</td>
              <td>$($browserCompliant["Firefox"])</td>
              <td>$($browserCompliant["Acrobat"])</td>
              <td>$($browserCompliant["Office"])</td>
          </tr>
          <tr>
              <td>Non-Compliant</td>
              <td>$($browserNonCompliant["Edge"])</td>
              <td>$($browserNonCompliant["Chrome"])</td>
              <td>$($browserNonCompliant["Firefox"])</td>
              <td>$($browserNonCompliant["Acrobat"])</td>
              <td>$($browserNonCompliant["Office"])</td>
          </tr>
          <tr>
              <td>Total</td>
              <td>$($browserTotal["Edge"])</td>
              <td>$($browserTotal["Chrome"])</td>
              <td>$($browserTotal["Firefox"])</td>
              <td>$($browserTotal["Acrobat"])</td>
              <td>$($browserTotal["Office"])</td>
          </tr>
          <tr>
              <td>Percentage</td>
              <td>$($browserPct["Edge"])%</td>
              <td>$($browserPct["Chrome"])%</td>
              <td>$($browserPct["Firefox"])%</td>
              <td>$($browserPct["Acrobat"])%</td>
              <td>$($browserPct["Office"])%</td>
          </tr>
      </tbody>
  </table>
</div>
"@


            # Compute average compliance across the five products
            $avgBrowserCompliance = [math]::Round((($browserPct["Edge"] + $browserPct["Chrome"] + $browserPct["Firefox"]) / 3), 0)
            $browserSummaryText = "Browsers are $avgBrowserCompliance% compliant in your environment"
        }
        else {
            # No software records
            $totalRecords = 0
            $outdatedCount = 0
            $compliancePercent = 0
            $top20Rows = ""
            $top10Rows = ""
            $deployRows = ""
            $chartLabels = ""
            $chartValues = ""
            $lineLabels = ""
            $lineValues = ""

            # No browser data either
            $browserTableHtml = "<!-- No browser data -->"
            $browserSummaryText = "Browsers are 0% compliant"
        }
    
        # Determine if summary tables have data; if not, hide the table and corresponding chart.
        $top20Style = if ($top20Rows -eq "") { "display:none;" } else { "" }
        $top10Style = if ($top10Rows -eq "") { "display:none;" } else { "" }

        # Build the full SoftwareInventory table rows with Outdated highlighting.
        $invRows = ""
        foreach ($item in $Data["SoftwareInventory"]) {
            if (($item.Outdated -eq $true) -or ($item.Outdated -eq "True")) {
                $row = "<tr class='table-danger'>"
            }
            else {
                $row = "<tr>"
            }
            foreach ($prop in $item.PSObject.Properties) {
                $row += "<td>" + (Encode-Html $prop.Value) + "</td>"
            }
            $row += "</tr>`n"
            $invRows += $row
        }

        # Generate dynamic headers for the SoftwareInventory table based on CSV data.
        if ($Data["SoftwareInventory"].Count -gt 0) {
            $headers = ( $Data["SoftwareInventory"][0].PSObject.Properties.Name | ForEach-Object { "<th>" + (Encode-Html $_) + "</th>" } ) -join ""
        }
        else {
            $headers = "<th>Computer Name</th><th>Product Name</th><th>Product Publisher</th><th>Product Version</th><th>Install Date</th><th>Agent Time</th><th>Last Logon Time Stamp</th><th>Device Active</th><th>Architecture</th><th>Outdated</th>"
        }
    
        # Build additional tabs for other functions (e.g. InsightVM_Assets)
        $extraTabsSidebar = ""
        $extraTabsContent = ""
        foreach ($key in $Data.Keys) {
            if ($key -ne "SoftwareInventory" -and $key -ne "Summary") {
                $safeTabId = $DataSourceName + "-" + $key
                # Build sidebar nav item for the extra tab.
                $extraTabsSidebar += "            <li class='nav-item'>
                <a class='nav-link' data-toggle='tab' href='#$safeTabId' role='tab' aria-selected='false'>$key</a>
            </li>`n"
            
                # Build dynamic header row for this extra function.
                if ($Data[$key].Count -gt 0) {
                    $extraHeaders = ( $Data[$key][0].PSObject.Properties.Name | ForEach-Object { "<th>" + (Encode-Html $_) + "</th>" } ) -join ""
                }
                else {
                    $extraHeaders = ""
                }
                # Build table rows.
                $extraRows = ""
                foreach ($entry in $Data[$key]) {
                    # If this record has a MissingPatches property with value "true" (ignoring case), add table-danger class.
                    if ( $entry.PSObject.Properties.Name -contains "MissingPatches" -and ($entry.MissingPatches -match '^(?i:true)$') ) {
                        $row = "<tr class='table-danger'>"
                    }
                    else {
                        $row = "<tr>"
                    }
                    foreach ($prop in $entry.PSObject.Properties) {
                        $row += "<td>" + (Encode-Html $prop.Value) + "</td>"
                    }
                    $row += "</tr>`n"
                    $extraRows += $row
                }
                # Wrap extra tables in a table-container div (with 20px padding)
                $extraTabsContent += "<div class='tab-pane fade' id='$safeTabId' role='tabpanel'>
    <h2>$key</h2>
    <div class='table-container'>
    <table class='table table-excel data-table'>
        <thead>
            <tr>$extraHeaders</tr>
        </thead>
        <tbody>
$extraRows
        </tbody>
    </table>
    </div>
</div>`n"
            }
        }
    
        # Build the HTML template using a here-string.
        # We add placeholders {14} for the "Browsers are X% compliant" text, and {15} for the browser table HTML.
        $htmlTemplate = @'
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8" />
    <title>{0} Report</title>
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/twitter-bootstrap/4.6.0/css/bootstrap.min.css" />
    <link rel="stylesheet" href="https://cdn.datatables.net/1.11.5/css/dataTables.bootstrap4.min.css" />
    <link rel="stylesheet" href="https://cdn.datatables.net/buttons/1.7.0/css/buttons.bootstrap4.min.css" />
    <style>
        /* Excel-like blue theme (TableStyleMedium9 mimic) */
        .table-excel {{
            border: 1px solid #c6d9f1;
            border-collapse: collapse;
        }}
        .table-excel th, .table-excel td {{
            border: 1px solid #c6d9f1;
            padding: 5px;
        }}
        .table-excel th {{
            background-color: #4f81bd;
            color: #ffffff;
        }}
        .table-excel tbody tr:nth-child(even) {{
            background-color: #dce6f1;
        }}
        .table-danger {{ color: #a00 !important; background-color: #f8d7da !important; }}
        .data-table tbody tr:hover {{
            background-color: #92d3f5;
            transition: background-color 0.3s ease;
        }}
        /* Fixed sidebar */
        #sideMenu {{
            position: fixed;
            top: 0;
            left: 0;
            width: 250px;
            height: 100vh;
            overflow-y: auto;
            background-color: #f8f9fa;
            border-right: 1px solid #ddd;
        }}
        /* Main content area */
        .content-area {{
            margin-left: 250px;
            width: calc(100% - 250px);
        }}
        body {{
            margin: 0;
            padding: 0;
        }}
        /* Reduce pie chart size */
        #chart-compliance {{
            width: 200px !important;
            max-width: 200px;  /* Adjust if you want it smaller */
            height: 200px !important;
        }}
        /* Side-by-side row and column styling */
        .side-by-side-row {{
            display: flex;
            flex-direction: row;
            flex-wrap: nowrap;
            justify-content: space-between;
        }}
        .side-by-side-col {{
            flex: 0 0 50%;       /* Force each column to exactly 50% width */
            box-sizing: border-box;  /* Include padding in width */
            padding: 20px;
        }}
        /* Table container for CSV-loaded tables (20px padding, no overflow) */
        .table-container {{
            padding: 20px;
        }}
    </style>
</head>
<body>
    <div id="sideMenu">
        <ul class="nav flex-column nav-pills" role="tablist">
            <li class="nav-item">
                <a class="nav-link active" data-toggle="tab" href="#{0}-Summary" role="tab" aria-selected="true">Summary</a>
            </li>
            <li class="nav-item">
                <a class="nav-link" data-toggle="tab" href="#{0}-SoftwareInventory" role="tab" aria-selected="false">SoftwareInventory</a>
            </li>
{9}
        </ul>
    </div>
    <div class="content-area">
        <!-- Header Row: Title, compliance Pie Chart, and Browser Table -->
        <div class="row">
            <div class="col-md-4">
                <h1>{0} Report</h1>
                <p><strong>Total Software Records:</strong> {1} &nbsp; | &nbsp; <strong>Outdated:</strong> {2} &nbsp; (Compliance: {3}%)</p>
                <p><strong>{14}</strong></p> <!-- "Browsers are X% compliant" -->
            </div>
            <div class="col-md-4">
                <canvas id="chart-compliance"></canvas>
            </div>
            <div class="col-md-4">
                {15} <!-- The small browser compliance table -->
            </div>
        </div>
        <hr/>
        <!-- Summary Tab Content -->
        <div class="tab-content" id="tabContent">
            <div class="tab-pane fade show active" id="{0}-Summary" role="tabpanel">
                <div class="side-by-side-row" style="{12}">
                    <div class="side-by-side-col">
                        <h4>Top 20 Outdated Software</h4>
                        <table id="table-Top20Outdated" class="table table-excel data-table">
                            <thead>
                                <tr>
                                    <th>Product Name</th>
                                    <th>Outdated Count</th>
                                    <th>Percentage</th>
                                </tr>
                            </thead>
                            <tbody>
{4}
                            </tbody>
                        </table>
                    </div>
                    <div class="side-by-side-col">
                        <!-- Bar Chart -->
                        <canvas id="chart-deployment" style="height:500px;"></canvas>
                    </div>
                </div>
                <div class="side-by-side-row" style="margin-top:30px; {13}">
                    <div class="side-by-side-col">
                        <h4>Top 10 Recently Installed Software</h4>
                        <table id="table-Top10Recent" class="table table-excel data-table">
                            <thead>
                                <tr>
                                    <th>Computer Name</th>
                                    <th>Product Name</th>
                                    <th>Install Date</th>
                                </tr>
                            </thead>
                            <tbody>
{5}
                            </tbody>
                        </table>
                    </div>
                    <div class="side-by-side-col">
                        <!-- Line Chart -->
                        <canvas id="chart-recent" style="height:500px;"></canvas>
                    </div>
                </div>
                <div class="row" style="margin-top:30px;">
                    <div class="col-md-12">
                        <hr>
                        <h4>Software Deployment Count</h4>
                        <div class="table-container">
                        <table id="table-DeploymentCount" class="table table-excel data-table">
                            <thead>
                                <tr>
                                    <th>Product Name</th>
                                    <th>Product Publisher</th>
                                    <th>Product Version</th>
                                    <th>Install Count</th>
                                </tr>
                            </thead>
                            <tbody>
{6}
                            </tbody>
                        </table>
                        </div>
                    </div>
                </div>
            </div>
            <!-- SoftwareInventory Tab -->
            <div class="tab-pane fade" id="{0}-SoftwareInventory" role="tabpanel">
                <h2>SoftwareInventory</h2>
                <div class="table-container">
                <table id="table-SoftwareInventory" class="table table-excel data-table">
                    <thead>
                        <tr>
{10}
                        </tr>
                    </thead>
                    <tbody>
{7}
                    </tbody>
                </table>
                </div>
            </div>
{11}
        </div>
    </div>
    <script src="https://code.jquery.com/jquery-3.5.1.min.js"></script>
    <script src="https://cdnjs.cloudflare.com/ajax/libs/twitter-bootstrap/4.6.0/js/bootstrap.bundle.min.js"></script>
    <script src="https://cdn.datatables.net/1.11.5/js/jquery.dataTables.min.js"></script>
    <script src="https://cdn.datatables.net/1.11.5/js/dataTables.bootstrap4.min.js"></script>
    <script src="https://cdn.datatables.net/buttons/1.7.0/js/dataTables.buttons.min.js"></script>
    <script src="https://cdn.datatables.net/buttons/1.7.0/js/buttons.bootstrap4.min.js"></script>
    <script src="https://cdn.datatables.net/buttons/1.7.0/js/buttons.html5.min.js"></script>
    <script src="https://cdnjs.cloudflare.com/ajax/libs/pdfmake/0.1.36/pdfmake.min.js"></script>
    <script src="https://cdnjs.cloudflare.com/ajax/libs/pdfmake/0.1.36/vfs_fonts.js"></script>
    <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
    <script>
__JSCODE__
    </script>
</body>
</html>
'@
    
        # Build the JavaScript block using a here-string.
        $jsBlock = @'
$(document).ready(function() {
    console.log("Initializing DataTables...");
    $(".data-table").DataTable({
       dom: "lfBrtip",
       pageLength: 100,
       buttons: [
         { extend: "csvHtml5", text: "Export CSV" },
         { extend: "pdfHtml5", text: "Export PDF" }
       ]
    });
    $("a[data-toggle=\"tab\"]").on("shown.bs.tab", function() {
       $.fn.dataTable.tables({ visible: true, api: true }).columns.adjust();
    });

    $("#table-Top20Outdated").DataTable().order([1, "desc"]).draw();

    var ctxPie = document.getElementById("chart-compliance").getContext("2d");
    new Chart(ctxPie, {
        type: "pie",
        data: {
            labels: ["Up-to-date", "Outdated"],
            datasets: [{
                data: [__UPTODATE__, __OUTDATED__],
                backgroundColor: ["#28a745", "#dc3545"]
            }]
        },
        options: { plugins: { legend: { position: "bottom" } } }
    });
    var ctxBar = document.getElementById("chart-deployment").getContext("2d");
new Chart(ctxBar, {
    type: "bar",
    data: {
        labels: [__CHARTLABELS__],
        datasets: [{
            label: "Deployment Count",
            data: [__CHARTVALUES__],
            backgroundColor: "#007bff"
        }]
    },
    options: {
        responsive: false,           // disable responsiveness
        maintainAspectRatio: false,  // do not maintain aspect ratio
        scales: {
            xAxes: [{
                ticks: { autoSkip: false, maxRotation: 45, minRotation: 45 }
            }]
        },
        plugins: {
            legend: { display: false }
        }
    }
});


var ctxLine = document.getElementById("chart-recent").getContext("2d");
new Chart(ctxLine, {
    type: "bar",
    data: {
        labels: [__LINELABELS__],
        datasets: [{
            label: "Install Count",
            data: [__LINEVALUES__],
            backgroundColor: "#007bff",
            fill: false
        }]
    },
    options: {
        responsive: false,           // disable responsiveness
        maintainAspectRatio: false,  // do not maintain aspect ratio
        scales: {
            xAxes: [{
                ticks: { autoSkip: false, maxRotation: 45, minRotation: 45 }
            }]
        }
    }
});

});
'@
    
        # Replace placeholders in the JS block.
        $jsBlock = $jsBlock -replace '__UPTODATE__', ($totalRecords - $outdatedCount).ToString() `
            -replace '__OUTDATED__', $outdatedCount.ToString() `
            -replace '__CHARTLABELS__', $chartLabels `
            -replace '__CHARTVALUES__', $chartValues `
            -replace '__LINELABELS__', $lineLabels `
            -replace '__LINEVALUES__', $lineValues

        # Format the HTML template (which still has the __JSCODE__ marker).
        # We now have two additional placeholders: {14} = browserSummaryText, {15} = browserTableHtml.
        # The existing placeholders are used as before (through {13}). We'll append ours at the end.
        $htmlReport = $htmlTemplate -f $DataSourceName, # {0}
        $totalRecords, # {1}
        $outdatedCount, # {2}
        $compliancePercent, # {3}
        $top20Rows, # {4}
        $top10Rows, # {5}
        $deployRows, # {6}
        $invRows, # {7}
        "__JSCODE__", # {8} (we'll replace this below)
        $extraTabsSidebar, # {9}
        $headers, # {10}
        $extraTabsContent, # {11}
        $top20Style, # {12}
        $top10Style, # {13}
        $browserSummaryText, # {14}
        $browserTableHtml             # {15}

        # Replace the __JSCODE__ marker with the actual JavaScript block.
        $htmlReport = $htmlReport -replace '__JSCODE__', $jsBlock

        return $htmlReport
    }

    # ---------------------------
    # MAIN SCRIPT EXECUTION
    # ---------------------------
    $dataSources = Import-CSVData
    if ($dataSources.Count -eq 0) {
        Write-Host "No data to process."
    }

    foreach ($sourceName in $dataSources.Keys) {
        $functionsData = $dataSources[$sourceName]
        $htmlReport = Generate-HTMLReport -DataSourceName $sourceName -Data $functionsData
        $outputPath = Join-Path $PSScriptRoot "${sourceName}_report.html"
        $htmlReport | Out-File -FilePath $outputPath -Encoding UTF8
        # Write-Host "Generated report: $outputPath"
    }


}

#@note Test-CMSoftware-Ingestion REMOVE - NOT USED
function Test-CMSoftware-Ingestion {
    param (
    )
    return
    if ([System.IO.File]::Exists("$PSScriptRoot\ConfigMgr_oftwareInventory32.csv") -and [System.IO.File]::Exists("$PSScriptRoot\ConfigMgr_SoftwareInventory64.csv")) {
        $tempDir = $env:TEMP
        If ($global:IsSingleDevice) {
            $tempDir = $Global:CADSaveDirectory 
        }
        $outputPath = "$tempDir\CMSoftwareInventory.xlsx"
        Highlight-OutdatedSoftwareInExcel -CSV32 "$PSScriptRoot\ConfigMgr_SoftwareInventory32.csv" -CSV64 "$PSScriptRoot\ConfigMgr_SoftwareInventory64.csv" -ExcelOut "$outputPath" 
    }
    else {
        Write-Host "CMSoftwareInventory32.csv or CMSoftwareInventory64.csv does not exist."
    }
}
#########################################################################################
#################################CMSSoftware#############################################
#########################################################################################

# Restrict Administrative Privileges

function AppendRestrictAdminTableData {
    param (
        $MergeType,
        $Data
    )
    $Global:RestrictAdminTableData += [PSCustomObject]@{
        MergeType = $MergeType
        Data      = $Data
    }
}

$sourcePS_LSA = @'
using System;
namespace PS_LSA
{
    using System.ComponentModel;
    using System.Runtime.InteropServices;
    using System.Security;
    using System.Security.Principal;
    using LSA_HANDLE = IntPtr;

    public enum Rights
    {
        SeTrustedCredManAccessPrivilege,             // Access Credential Manager as a trusted caller
        SeNetworkLogonRight,                         // Access this computer from the network
        SeTcbPrivilege,                              // Act as part of the operating system
        SeMachineAccountPrivilege,                   // Add workstations to domain
        SeIncreaseQuotaPrivilege,                    // Adjust memory quotas for a process
        SeInteractiveLogonRight,                     // Allow log on locally
        SeRemoteInteractiveLogonRight,               // Allow log on through Remote Desktop Services
        SeBackupPrivilege,                           // Back up files and directories
        SeChangeNotifyPrivilege,                     // Bypass traverse checking
        SeSystemtimePrivilege,                       // Change the system time
        SeTimeZonePrivilege,                         // Change the time zone
        SeCreatePagefilePrivilege,                   // Create a pagefile
        SeCreateTokenPrivilege,                      // Create a token object
        SeCreateGlobalPrivilege,                     // Create global objects
        SeCreatePermanentPrivilege,                  // Create permanent shared objects
        SeCreateSymbolicLinkPrivilege,               // Create symbolic links
        SeDebugPrivilege,                            // Debug programs
        SeDenyNetworkLogonRight,                     // Deny access this computer from the network
        SeDenyBatchLogonRight,                       // Deny log on as a batch job
        SeDenyServiceLogonRight,                     // Deny log on as a service
        SeDenyInteractiveLogonRight,                 // Deny log on locally
        SeDenyRemoteInteractiveLogonRight,           // Deny log on through Remote Desktop Services
        SeEnableDelegationPrivilege,                 // Enable computer and user accounts to be trusted for delegation
        SeRemoteShutdownPrivilege,                   // Force shutdown from a remote system
        SeAuditPrivilege,                            // Generate security audits
        SeImpersonatePrivilege,                      // Impersonate a client after authentication
        SeIncreaseWorkingSetPrivilege,               // Increase a process working set
        SeIncreaseBasePriorityPrivilege,             // Increase scheduling priority
        SeLoadDriverPrivilege,                       // Load and unload device drivers
        SeLockMemoryPrivilege,                       // Lock pages in memory
        SeBatchLogonRight,                           // Log on as a batch job
        SeServiceLogonRight,                         // Log on as a service
        SeSecurityPrivilege,                         // Manage auditing and security log
        SeRelabelPrivilege,                          // Modify an object label
        SeSystemEnvironmentPrivilege,                // Modify firmware environment values
        SeDelegateSessionUserImpersonatePrivilege,   // Obtain an impersonation token for another user in the same session
        SeManageVolumePrivilege,                     // Perform volume maintenance tasks
        SeProfileSingleProcessPrivilege,             // Profile single process
        SeSystemProfilePrivilege,                    // Profile system performance
        SeUnsolicitedInputPrivilege,                 // "Read unsolicited input from a terminal device"
        SeUndockPrivilege,                           // Remove computer from docking station
        SeAssignPrimaryTokenPrivilege,               // Replace a process level token
        SeRestorePrivilege,                          // Restore files and directories
        SeShutdownPrivilege,                         // Shut down the system
        SeSyncAgentPrivilege,                        // Synchronize directory service data
        SeTakeOwnershipPrivilege                     // Take ownership of files or other objects
    }

    [StructLayout(LayoutKind.Sequential)]
    struct LSA_OBJECT_ATTRIBUTES
    {
        internal int Length;
        internal IntPtr RootDirectory;
        internal IntPtr ObjectName;
        internal int Attributes;
        internal IntPtr SecurityDescriptor;
        internal IntPtr SecurityQualityOfService;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct LSA_UNICODE_STRING
    {
        internal ushort Length;
        internal ushort MaximumLength;
        [MarshalAs(UnmanagedType.LPWStr)]
        internal string Buffer;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct LSA_ENUMERATION_INFORMATION
    {
        internal IntPtr PSid;
    }

    internal sealed class Win32Sec
    {
        [DllImport("advapi32", CharSet = CharSet.Unicode, SetLastError = true)]
        internal static extern uint LsaOpenPolicy(
            LSA_UNICODE_STRING[] SystemName,
            ref LSA_OBJECT_ATTRIBUTES ObjectAttributes,
            int AccessMask,
            out IntPtr PolicyHandle
        );

        [DllImport("advapi32", CharSet = CharSet.Unicode, SetLastError = true)]
        internal static extern uint LsaAddAccountRights(
            LSA_HANDLE PolicyHandle,
            IntPtr pSID,
            LSA_UNICODE_STRING[] UserRights,
            int CountOfRights
        );

        [DllImport("advapi32", CharSet = CharSet.Unicode, SetLastError = true)]
        internal static extern uint LsaRemoveAccountRights(
            LSA_HANDLE PolicyHandle,
            IntPtr pSID,
            bool AllRights,
            LSA_UNICODE_STRING[] UserRights,
            int CountOfRights
        );

        [DllImport("advapi32", CharSet = CharSet.Unicode, SetLastError = true)]
        internal static extern uint LsaEnumerateAccountRights(
            LSA_HANDLE PolicyHandle,
            IntPtr pSID,
            out IntPtr /*LSA_UNICODE_STRING[]*/ UserRights,
            out ulong CountOfRights
        );

        [DllImport("advapi32", CharSet = CharSet.Unicode, SetLastError = true)]
        internal static extern uint LsaEnumerateAccountsWithUserRight(
            LSA_HANDLE PolicyHandle,
            LSA_UNICODE_STRING[] UserRights,
            out IntPtr EnumerationBuffer,
            out ulong CountReturned
        );

        [DllImport("advapi32")]
        internal static extern int LsaNtStatusToWinError(int NTSTATUS);

        [DllImport("advapi32")]
        internal static extern int LsaClose(IntPtr PolicyHandle);

        [DllImport("advapi32")]
        internal static extern int LsaFreeMemory(IntPtr Buffer);
    }

    internal sealed class Sid : IDisposable
    {
        public IntPtr pSid = IntPtr.Zero;
        public SecurityIdentifier sid = null;

        public Sid(string account)
        {
            try { sid = new SecurityIdentifier(account); }
            catch { sid = (SecurityIdentifier)(new NTAccount(account)).Translate(typeof(SecurityIdentifier)); }
            Byte[] buffer = new Byte[sid.BinaryLength];
            sid.GetBinaryForm(buffer, 0);

            pSid = Marshal.AllocHGlobal(sid.BinaryLength);
            Marshal.Copy(buffer, 0, pSid, sid.BinaryLength);
        }

        public void Dispose()
        {
            if (pSid != IntPtr.Zero)
            {
                Marshal.FreeHGlobal(pSid);
                pSid = IntPtr.Zero;
            }
            GC.SuppressFinalize(this);
        }
        ~Sid() { Dispose(); }
    }

    public sealed class LsaWrapper : IDisposable
    {
        enum Access : int
        {
            POLICY_READ = 0x20006,
            POLICY_ALL_ACCESS = 0x00F0FFF,
            POLICY_EXECUTE = 0X20801,
            POLICY_WRITE = 0X207F8
        }
        const uint STATUS_ACCESS_DENIED = 0xc0000022;
        const uint STATUS_INSUFFICIENT_RESOURCES = 0xc000009a;
        const uint STATUS_NO_MEMORY = 0xc0000017;
        const uint STATUS_OBJECT_NAME_NOT_FOUND = 0xc0000034;
        const uint STATUS_NO_MORE_ENTRIES = 0x8000001a;

        IntPtr lsaHandle;

        public LsaWrapper() : this(null) { } // local system if systemName is null
        public LsaWrapper(string systemName)
        {
            LSA_OBJECT_ATTRIBUTES lsaAttr;
            lsaAttr.RootDirectory = IntPtr.Zero;
            lsaAttr.ObjectName = IntPtr.Zero;
            lsaAttr.Attributes = 0;
            lsaAttr.SecurityDescriptor = IntPtr.Zero;
            lsaAttr.SecurityQualityOfService = IntPtr.Zero;
            lsaAttr.Length = Marshal.SizeOf(typeof(LSA_OBJECT_ATTRIBUTES));
            lsaHandle = IntPtr.Zero;
            LSA_UNICODE_STRING[] system = null;
            if (systemName != null)
            {
                system = new LSA_UNICODE_STRING[1];
                system[0] = InitLsaString(systemName);
            }

            uint ret = Win32Sec.LsaOpenPolicy(system, ref lsaAttr, (int)Access.POLICY_ALL_ACCESS, out lsaHandle);
            if (ret == 0) return;
            if (ret == STATUS_ACCESS_DENIED) throw new UnauthorizedAccessException();
            if ((ret == STATUS_INSUFFICIENT_RESOURCES) || (ret == STATUS_NO_MEMORY)) throw new OutOfMemoryException();
            throw new Win32Exception(Win32Sec.LsaNtStatusToWinError((int)ret));
        }

        public void AddPrivilege(string account, Rights privilege)
        {
            uint ret = 0;
            using (Sid sid = new Sid(account))
            {
                LSA_UNICODE_STRING[] privileges = new LSA_UNICODE_STRING[1];
                privileges[0] = InitLsaString(privilege.ToString());
                ret = Win32Sec.LsaAddAccountRights(lsaHandle, sid.pSid, privileges, 1);
            }
            if (ret == 0) return;
            if (ret == STATUS_ACCESS_DENIED) throw new UnauthorizedAccessException();
            if ((ret == STATUS_INSUFFICIENT_RESOURCES) || (ret == STATUS_NO_MEMORY)) throw new OutOfMemoryException();
            throw new Win32Exception(Win32Sec.LsaNtStatusToWinError((int)ret));
        }

        public void RemovePrivilege(string account, Rights privilege)
        {
            uint ret = 0;
            using (Sid sid = new Sid(account))
            {
                LSA_UNICODE_STRING[] privileges = new LSA_UNICODE_STRING[1];
                privileges[0] = InitLsaString(privilege.ToString());
                ret = Win32Sec.LsaRemoveAccountRights(lsaHandle, sid.pSid, false, privileges, 1);
            }
            if (ret == 0) return;
            if (ret == STATUS_ACCESS_DENIED) throw new UnauthorizedAccessException();
            if ((ret == STATUS_INSUFFICIENT_RESOURCES) || (ret == STATUS_NO_MEMORY)) throw new OutOfMemoryException();
            throw new Win32Exception(Win32Sec.LsaNtStatusToWinError((int)ret));
        }

        public Rights[] EnumerateAccountPrivileges(string account)
        {
            uint ret = 0;
            ulong count = 0;
            IntPtr privileges = IntPtr.Zero;
            Rights[] rights = null;

            using (Sid sid = new Sid(account))
            {
                ret = Win32Sec.LsaEnumerateAccountRights(lsaHandle, sid.pSid, out privileges, out count);
            }
            if (ret == 0)
            {
                rights = new Rights[count];
                for (int i = 0; i < (int)count; i++)
                {
                    LSA_UNICODE_STRING str = (LSA_UNICODE_STRING)Marshal.PtrToStructure(
                        IntPtr.Add(privileges, i * Marshal.SizeOf(typeof(LSA_UNICODE_STRING))),
                        typeof(LSA_UNICODE_STRING));
                    rights[i] = (Rights)Enum.Parse(typeof(Rights), str.Buffer);
                }
                Win32Sec.LsaFreeMemory(privileges);
                return rights;
            }
            if (ret == STATUS_OBJECT_NAME_NOT_FOUND) return null;  // No privileges assigned
            if (ret == STATUS_ACCESS_DENIED) throw new UnauthorizedAccessException();
            if ((ret == STATUS_INSUFFICIENT_RESOURCES) || (ret == STATUS_NO_MEMORY)) throw new OutOfMemoryException();
            throw new Win32Exception(Win32Sec.LsaNtStatusToWinError((int)ret));
        }

        public string[] EnumerateAccountsWithUserRight(Rights privilege, bool resolveSid = true)
        {
            uint ret = 0;
            ulong count = 0;
            LSA_UNICODE_STRING[] rights = new LSA_UNICODE_STRING[1];
            rights[0] = InitLsaString(privilege.ToString());
            IntPtr buffer = IntPtr.Zero;
            string[] accounts = null;

            ret = Win32Sec.LsaEnumerateAccountsWithUserRight(lsaHandle, rights, out buffer, out count);
            if (ret == 0)
            {
                accounts = new string[count];
                for (int i = 0; i < (int)count; i++)
                {
                    LSA_ENUMERATION_INFORMATION LsaInfo = (LSA_ENUMERATION_INFORMATION)Marshal.PtrToStructure(
                        IntPtr.Add(buffer, i * Marshal.SizeOf(typeof(LSA_ENUMERATION_INFORMATION))),
                        typeof(LSA_ENUMERATION_INFORMATION));

                        if (resolveSid) {
                            try {
                                accounts[i] = (new SecurityIdentifier(LsaInfo.PSid)).Translate(typeof(NTAccount)).ToString();
                            } catch (System.Security.Principal.IdentityNotMappedException) {
                                accounts[i] = (new SecurityIdentifier(LsaInfo.PSid)).ToString();
                            }
                        } else { accounts[i] = (new SecurityIdentifier(LsaInfo.PSid)).ToString(); }
                }
                Win32Sec.LsaFreeMemory(buffer);
                return accounts;
            }
            if (ret == STATUS_NO_MORE_ENTRIES) return null;  // No accounts assigned
            if (ret == STATUS_ACCESS_DENIED) throw new UnauthorizedAccessException();
            if ((ret == STATUS_INSUFFICIENT_RESOURCES) || (ret == STATUS_NO_MEMORY)) throw new OutOfMemoryException();
            throw new Win32Exception(Win32Sec.LsaNtStatusToWinError((int)ret));
        }

        public void Dispose()
        {
            if (lsaHandle != IntPtr.Zero)
            {
                Win32Sec.LsaClose(lsaHandle);
                lsaHandle = IntPtr.Zero;
            }
            GC.SuppressFinalize(this);
        }
        ~LsaWrapper() { Dispose(); }

        // helper functions:
        static LSA_UNICODE_STRING InitLsaString(string s)
        {
            // Unicode strings max. 32KB
            if (s.Length > 0x7ffe) throw new ArgumentException("String too long");
            LSA_UNICODE_STRING lus = new LSA_UNICODE_STRING();
            lus.Buffer = s;
            lus.Length = (ushort)(s.Length * sizeof(char));
            lus.MaximumLength = (ushort)(lus.Length + sizeof(char));
            return lus;
        }
    }

    public sealed class TokenManipulator
    {
        [StructLayout(LayoutKind.Sequential, Pack = 1)]
        internal struct TokPriv1Luid
        {
            public int Count;
            public long Luid;
            public int Attr;
        }

        internal const int SE_PRIVILEGE_DISABLED = 0x00000000;
        internal const int SE_PRIVILEGE_ENABLED = 0x00000002;
        internal const int TOKEN_QUERY = 0x00000008;
        internal const int TOKEN_ADJUST_PRIVILEGES = 0x00000020;

        internal sealed class Win32Token
        {
            [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
            internal static extern bool AdjustTokenPrivileges(
                IntPtr htok,
                bool disall,
                ref TokPriv1Luid newst,
                int len,
                IntPtr prev,
                IntPtr relen
            );

            [DllImport("kernel32.dll", ExactSpelling = true)]
            internal static extern IntPtr GetCurrentProcess();

            [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
            internal static extern bool OpenProcessToken(
                IntPtr h,
                int acc,
                ref IntPtr phtok
            );

            [DllImport("advapi32.dll", SetLastError = true)]
            internal static extern bool LookupPrivilegeValue(
                string host,
                string name,
                ref long pluid
            );

            [DllImport("kernel32.dll", ExactSpelling = true)]
            internal static extern bool CloseHandle(
                IntPtr phtok
            );
        }

        public static void AddPrivilege(Rights privilege)
        {
            bool retVal;
            int lasterror;
            TokPriv1Luid tp;
            IntPtr hproc = Win32Token.GetCurrentProcess();
            IntPtr htok = IntPtr.Zero;
            retVal = Win32Token.OpenProcessToken(hproc, TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, ref htok);
            tp.Count = 1;
            tp.Luid = 0;
            tp.Attr = SE_PRIVILEGE_ENABLED;
            retVal = Win32Token.LookupPrivilegeValue(null, privilege.ToString(), ref tp.Luid);
            retVal = Win32Token.AdjustTokenPrivileges(htok, false, ref tp, Marshal.SizeOf(tp), IntPtr.Zero, IntPtr.Zero);
            Win32Token.CloseHandle(htok);
            lasterror = Marshal.GetLastWin32Error();
            if (lasterror != 0) throw new Win32Exception();
        }

        public static void RemovePrivilege(Rights privilege)
        {
            bool retVal;
            int lasterror;
            TokPriv1Luid tp;
            IntPtr hproc = Win32Token.GetCurrentProcess();
            IntPtr htok = IntPtr.Zero;
            retVal = Win32Token.OpenProcessToken(hproc, TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, ref htok);
            tp.Count = 1;
            tp.Luid = 0;
            tp.Attr = SE_PRIVILEGE_DISABLED;
            retVal = Win32Token.LookupPrivilegeValue(null, privilege.ToString(), ref tp.Luid);
            retVal = Win32Token.AdjustTokenPrivileges(htok, false, ref tp, Marshal.SizeOf(tp), IntPtr.Zero, IntPtr.Zero);
            Win32Token.CloseHandle(htok);
            lasterror = Marshal.GetLastWin32Error();
            if (lasterror != 0) throw new Win32Exception();
        }
    }
}
'@

if (!$Global:UseSecurE8Utils) {
    Add-Type -TypeDefinition $sourcePS_LSA
}



function Convert-SIDtoName([String[]] $SIDs, [bool] $OnErrorReturnSID) {
    foreach ($sid in $SIDs) {
        try {
            $objSID = New-Object System.Security.Principal.SecurityIdentifier($sid) 
            $objUser = $objSID.Translate([System.Security.Principal.NTAccount]) 
            $objUser.Value
        }
        catch { if ($OnErrorReturnSID) { $sid } else { "" } }
    }
}

function Get-AccountsWithUserRight {
    <#
  .SYNOPSIS
    Gets all accounts that are assigned a specified privilege
  .DESCRIPTION
    Retrieves a list of all accounts that hold a specified right (privilege). The accounts returned are those that hold the specified privilege directly through the user account, not as part of membership to a group. A list of SIDs and account names is returned. For each SID that cannot be resolved to a name, the Account property is set to an empty string ("").
  .PARAMETER Right
    Name of the right to query. More than one right may be listed.

    Possible values: 
      SeTrustedCredManAccessPrivilege              Access Credential Manager as a trusted caller
      SeNetworkLogonRight                          Access this computer from the network
      SeTcbPrivilege                               Act as part of the operating system
      SeMachineAccountPrivilege                    Add workstations to domain
      SeIncreaseQuotaPrivilege                     Adjust memory quotas for a process
      SeInteractiveLogonRight                      Allow log on locally
      SeRemoteInteractiveLogonRight                Allow log on through Remote Desktop Services
      SeBackupPrivilege                            Back up files and directories
      SeChangeNotifyPrivilege                      Bypass traverse checking
      SeSystemtimePrivilege                        Change the system time
      SeTimeZonePrivilege                          Change the time zone
      SeCreatePagefilePrivilege                    Create a pagefile
      SeCreateTokenPrivilege                       Create a token object
      SeCreateGlobalPrivilege                      Create global objects
      SeCreatePermanentPrivilege                   Create permanent shared objects
      SeCreateSymbolicLinkPrivilege                Create symbolic links
      SeDebugPrivilege                             Debug programs
      SeDenyNetworkLogonRight                      Deny access this computer from the network
      SeDenyBatchLogonRight                        Deny log on as a batch job
      SeDenyServiceLogonRight                      Deny log on as a service
      SeDenyInteractiveLogonRight                  Deny log on locally
      SeDenyRemoteInteractiveLogonRight            Deny log on through Remote Desktop Services
      SeEnableDelegationPrivilege                  Enable computer and user accounts to be trusted for delegation
      SeRemoteShutdownPrivilege                    Force shutdown from a remote system
      SeAuditPrivilege                             Generate security audits
      SeImpersonatePrivilege                       Impersonate a client after authentication
      SeIncreaseWorkingSetPrivilege                Increase a process working set
      SeIncreaseBasePriorityPrivilege              Increase scheduling priority
      SeLoadDriverPrivilege                        Load and unload device drivers
      SeLockMemoryPrivilege                        Lock pages in memory
      SeBatchLogonRight                            Log on as a batch job
      SeServiceLogonRight                          Log on as a service
      SeSecurityPrivilege                          Manage auditing and security log
      SeRelabelPrivilege                           Modify an object label
      SeSystemEnvironmentPrivilege                 Modify firmware environment values
      SeDelegateSessionUserImpersonatePrivilege    Obtain an impersonation token for another user in the same session
      SeManageVolumePrivilege                      Perform volume maintenance tasks
      SeProfileSingleProcessPrivilege              Profile single process
      SeSystemProfilePrivilege                     Profile system performance
      SeUnsolicitedInputPrivilege                  "Read unsolicited input from a terminal device"
      SeUndockPrivilege                            Remove computer from docking station
      SeAssignPrimaryTokenPrivilege                Replace a process level token
      SeRestorePrivilege                           Restore files and directories
      SeShutdownPrivilege                          Shut down the system
      SeSyncAgentPrivilege                         Synchronize directory service data
      SeTakeOwnershipPrivilege                     Take ownership of files or other objects
  .PARAMETER Computer
    Specifies the name of the computer on which to run this cmdlet. If the input for this parameter is omitted, then the cmdlet runs on the local computer.
  .PARAMETER SidForUnresolvedName
    For each SID that cannot be resolved to a name, set the Account property to the SID instead of leaving it blank.
  .EXAMPLE
    Get-AccountsWithUserRight SeServiceLogonRight

    Returns a list of all accounts that hold the "Log on as a service" right.
  .EXAMPLE
    Get-AccountsWithUserRight -Right SeServiceLogonRight,SeDebugPrivilege -Computer TESTPC

    Returns a list of accounts that hold the "Log on as a service" right, and a list of accounts that hold the "Debug programs" right, on the TESTPC system.
  .INPUTS
    PS_LSA.Rights Right
    String Computer
    Switch SidForUnresolvedName
  .OUTPUTS
    String Account
    String SID
    String Right
  .LINK
    http://msdn.microsoft.com/en-us/library/ms721792.aspx
    http://msdn.microsoft.com/en-us/library/bb530716.aspx
 #>
    [CmdletBinding()]
    param (
        [Parameter(Position = 0, Mandatory = $true, ValueFromPipelineByPropertyName = $true, ValueFromPipeline = $true)]
        [Alias('Privilege')] [PS_LSA.Rights[]] $Right,
        [Parameter(ValueFromPipelineByPropertyName = $true, HelpMessage = "Computer name")]
        [Alias('System', 'ComputerName', 'Host')][String] $Computer,
        [switch] $SidForUnresolvedName
    )
    process {
        $lsa = New-Object PS_LSA.LsaWrapper($Computer)
        foreach ($Priv in $Right) {
            $sids = $lsa.EnumerateAccountsWithUserRight($Priv, $false)
            foreach ($sid in $sids) {
                $output = @{'Account' = (Convert-SIDtoName $sid $SidForUnresolvedName); 'SID' = $sid; 'Right' = $Priv; }
                Write-Output (New-Object -Typename PSObject -Prop $output)
            }
        }
    }
} # Gets all accounts that are assigned specified rights

Function Set-ConsoleStyle {
    $sourceConsoleFont = @"
        using System;
        using System.Runtime.InteropServices;

        public class ConsoleFont
        {
            [DllImport("kernel32.dll", SetLastError = true)]
            public static extern IntPtr GetStdHandle(int nStdHandle);
    
            [DllImport("kernel32.dll", SetLastError = true)]
            public static extern bool SetCurrentConsoleFontEx(
                IntPtr hConsoleOutput, 
                bool bMaximumWindow, 
                ref CONSOLE_FONT_INFOEX lpConsoleCurrentFontEx);

            [StructLayout(LayoutKind.Sequential)]
            public struct COORD
            {
                public short X;
                public short Y;
            }

            [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
            public struct CONSOLE_FONT_INFOEX
            {
                public int cbSize;
                public int nFont;
                public COORD dwFontSize;
                public int FontFamily;
                public int FontWeight;
                [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)]
                public string FaceName;
            }

            public static void SetFont(string fontName, short fontSize)
            {
                const int STD_OUTPUT_HANDLE = -11;
                IntPtr hConsole = GetStdHandle(STD_OUTPUT_HANDLE);
        
                CONSOLE_FONT_INFOEX font = new CONSOLE_FONT_INFOEX();
                font.cbSize = Marshal.SizeOf(font);
                font.dwFontSize.X = 0; // Width (0 lets system choose)
                font.dwFontSize.Y = fontSize; // Height in pixels
                font.FaceName = fontName; // Font name
                font.FontFamily = 0x36; // Fixed-width font (e.g., for Consolas)
                font.FontWeight = 400; // Normal weight

                SetCurrentConsoleFontEx(hConsole, false, ref font);
            }
        }
"@

    if (!$Global:UseSecurE8Utils) {
        Add-Type -TypeDefinition  $sourceConsoleFont
    }

    # Set font to "Consolas" with size 16
    [ConsoleFont]::SetFont("Consolas", 16)
}

function Get-ADObjectType {
    [CmdletBinding()]
    param(
        # Identity must be in "Domain\samAccountName" format.
        [Parameter(Mandatory = $true)]
        [string]$Identity
    )

    if ($Identity -notmatch "\\") {
        throw "Identity must be provided in 'Domain\samAccountName' format."
    }

    $parts = $Identity.Split("\", 2)
    $domain = $parts[0]
    $sam = $parts[1]

    # Get the default naming context from the domain.
    try {
        $rootDSE = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$domain/RootDSE")
        $namingContext = $rootDSE.Properties["defaultNamingContext"][0]
    }
    catch {
        throw "Failed to bind to LDAP://$domain/RootDSE. Error: $_"
    }

    $searchRoot = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$namingContext")
    $filter = "(&(sAMAccountName=$sam)(|(objectclass=user)(objectclass=group)))"
    $searcher = [adsisearcher]$filter
    $searcher.SearchRoot = $searchRoot
    $searcher.PageSize = 1000

    try {
        $result = $searcher.FindOne()
    }
    catch {
        throw "Error during search: $_"
    }

    if ($result -and $result.Properties["objectclass"]) {
        if ($result.Properties["objectclass"] -contains "user") {
            return $result.Properties
            #return "User"
        }
        elseif ($result.Properties["objectclass"] -contains "group") {
            return "Group"
        }
    }
    else {
        throw "No object found for $Identity"
    }
}

function Get-ADUsersFromGroup {
    [CmdletBinding()]
    param(
        # Accepts one of:
        #   • a full LDAP path (e.g. "LDAP://CN=Domain Admins,OU=Groups,DC=Contoso,DC=com")
        #   • a WinNT path (e.g. "WinNT://BUILTIN/Administrators,group")
        #   • a domain-qualified name (e.g. "INTERNAL\Domain Admins" or "BUILTIN\Administrators")
        #   • or just a group name (assumed to be an AD group in the default domain)
        [Parameter(Mandatory = $true)]
        [string]$Group
    )
    # if ($global:GlobalBoundParameters.ContainsKey('Verbose')) {
    #     Write-Host -ForegroundColor Cyan $Group
    # }
    AppendRestrictAdminTableData -MergeType 2 -Data $Group

    # Caches to avoid processing groups more than once.
    $visitedADGroups = @{}   # keyed by AD group DistinguishedName
    $visitedLocalGroups = @{}   # keyed by "Domain\GroupName" for local groups
    # Hashtable to collect unique AD users (keyed by distinguishedName).
    $adUsers = @{}

    # ------------------------------
    # Process an AD group by querying all user objects that are members (direct or nested)
    function Process-ADGroup {
        param(
            [string]$groupDN
        )
        # if ($global:GlobalBoundParameters.ContainsKey('Verbose')) {
        #     Write-host -ForegroundColor DarkGray "`t $groupDN"
        # }
        AppendRestrictAdminTableData -MergeType 3 -Data ([Regex]::Match($groupDN, 'CN=([^,]+)').Groups[1].Value)
        if ($visitedADGroups.ContainsKey($groupDN)) { return }
        $visitedADGroups[$groupDN] = $true

        # Use the recursive matching rule (OID 1.2.840.113556.1.4.1941) with samAccountType=805306368 (users)
        $filter = "(&(samAccountType=805306368)(memberOf:1.2.840.113556.1.4.1941:=$groupDN))"
        $searcher = [adsisearcher]$filter
        $searcher.PageSize = 1000
        try {
            $results = $searcher.FindAll()
        }
        catch {
            Write-Verbose "Error querying AD group $groupDN : $_"
            return
        }
        foreach ($result in $results) {
            if ($result.Properties["distinguishedname"]) {
                $dn = $result.Properties["distinguishedname"][0]
                if (-not $adUsers.ContainsKey($dn)) {
                    $props = @{}
                    foreach ($prop in $result.Properties.PropertyNames) {
                        $props[$prop] = $result.Properties[$prop]
                    }
                    $adUsers[$dn] = New-Object PSObject -Property $props

                    # Omit disabled accounts.
                    
                    
                    if (($props.useraccountcontrol[0] -band 2) -eq 2) {
                        # if ($global:GlobalBoundParameters.ContainsKey('Verbose')) {
                        #     Write-host -ForegroundColor Red "`t`t $($props.name) - DISABLED"
                        # }
                        AppendRestrictAdminTableData -MergeType 0 -Data "$($props.name) - DISABLED"
                    }
                    Else {
                        # if ($global:GlobalBoundParameters.ContainsKey('Verbose')) {
                        #     Write-host -ForegroundColor DarkGray "`t`t $($props.name)"
                        # }
                        AppendRestrictAdminTableData -MergeType 0 -Data "$($props.name)"
                    }
                    
                    
                }
            }
        }
    }

    # ------------------------------
    # Process a local group using Get-LocalGroupMember.
    function Process-LocalGroup {
        param(
            [string]$localGroupID  # Expected format: "DOMAIN\GroupName"
        )
        if ($visitedLocalGroups.ContainsKey($localGroupID)) { return }
        $visitedLocalGroups[$localGroupID] = $true

        $parts = $localGroupID.Split("\", 2)
        if ($parts.Count -ne 2) {
            Write-Verbose "Local group identifier not in expected format: $localGroupID"
            return
        }
        $groupName = $parts[1]
        try {
            $members = Get-LocalGroupMember -Group $groupName -ErrorAction Stop
        }
        catch {
            Write-Verbose "Error retrieving members for local group $localGroupID : $_"
            return
        }
        foreach ($member in $members) {
            if ($member.PrincipalSource -eq "ActiveDirectory") {
                if ($member.ObjectClass -eq "User") {
                    # When searching for an AD user, use only the sAMAccountName (exclude any domain prefix)
                    
                    $memberparts = ($($member.Name).Split("\", 2))[1]
                    

                    $userFilter = "(&(objectClass=user)(samAccountType=805306368)(sAMAccountName=$($memberparts)))"
                    $searcher = [adsisearcher]$userFilter
                    $searcher.PageSize = 1000
                    try {
                        $result = $searcher.FindOne()
                    }
                    catch {
                        Write-Verbose "Error searching for AD user $($member.Name): $_"
                        continue
                    }
                    if ($result -and $result.Properties["distinguishedname"]) {
                        $dn = $result.Properties["distinguishedname"][0]
                        if (-not $adUsers.ContainsKey($dn)) {
                            $props = @{}
                            foreach ($prop in $result.Properties.PropertyNames) {
                                $props[$prop] = $result.Properties[$prop]
                            }
                            $adUsers[$dn] = New-Object PSObject -Property $props
                        }
                    }
                }
                elseif ($member.ObjectClass -eq "Group") {
                    # For AD groups, search using only the group name (without the domain part)

                    $memberparts = ($($member.Name).Split("\", 2))[1]

                    $groupFilter = "(&(objectClass=group)(sAMAccountName=$($memberparts)))"
                    $searcher = [adsisearcher]$groupFilter
                    $searcher.PageSize = 1000
                    try {
                        $result = $searcher.FindOne()
                    }
                    catch {
                        Write-Verbose "Error searching for AD group $($member.Name): $_"
                        continue
                    }
                    if ($result -and $result.Properties["distinguishedname"]) {
                        $groupDN = $result.Properties["distinguishedname"][0]
                        Process-ADGroup -groupDN $groupDN
                    }
                }
            }
            elseif ($member.PrincipalSource -eq "Local") {
                # For nested local groups, recursively process them.
                if ($member.ObjectClass -eq "Group") {
                    $localID = "$($env:COMPUTERNAME)\$($member.Name)"
                    Process-LocalGroup -localGroupID $localID
                }
            }
        }
    }

    # ------------------------------
    # Determine the input type and process accordingly.
    if ($Group -like "LDAP://*") {
        # Input is a full LDAP path; extract the DN portion.
        if ($Group -match "^LDAP://(.+)$") {
            $groupDN = $matches[1]
            Process-ADGroup -groupDN $groupDN
        }
    }
    elseif ($Group -like "WinNT://*") {
        # Input is a WinNT path (local group).
        if ($Group -match "WinNT://([^/]+)/([^,]+),group") {
            $domainPart = $matches[1]
            $groupName = $matches[2]
            $localGroupID = "$domainPart\$groupName"
            Process-LocalGroup -localGroupID $localGroupID
        }
        else {
            Write-Error "Cannot parse WinNT group path: $Group"
            return
        }
    }
    elseif ($Group -match "\\") {
        # Input is in "Domain\GroupName" format.
        $parts = $Group.Split("\", 2)
        $domainPart = $parts[0]
        $groupName = $parts[1]
        if ($domainPart -ieq "BUILTIN" -or $domainPart -ieq $env:COMPUTERNAME) {
            Process-LocalGroup -localGroupID $Group
        }
        else {
            # For AD groups, remove the domain prefix when building the filter.
            $ObjectType = (Get-ADObjectType -Identity $Group)
            IF ($ObjectType -eq 'Group') {
                $groupFilter = "(&(objectClass=group)(sAMAccountName=$groupName))"
                $searcher = [adsisearcher]$groupFilter
                $searcher.PageSize = 1000
                try {
                    $result = $searcher.FindOne()
                }
                catch {
                    Write-Error "Error searching for AD group $Group : $_"
                    return
                }
                if ($result -and $result.Properties["distinguishedname"]) {
                    $groupDN = $result.Properties["distinguishedname"][0]
                    Process-ADGroup -groupDN $groupDN
                }
                else {
                    Write-Error "AD group '$Group' not found."
                    return
                }
            }
            else { return $ObjectType }
        }
        
    }
    else {
        # Only a group name provided; assume it's an AD group in the default domain.
        $groupFilter = "(&(objectClass=group)(sAMAccountName=$Group))"
        $searcher = [adsisearcher]$groupFilter
        $searcher.PageSize = 1000
        try {
            $result = $searcher.FindOne()
        }
        catch {
            Write-Error "Error searching for AD group $Group : $_"
            return
        }
        if ($result -and $result.Properties["distinguishedname"]) {
            $groupDN = $result.Properties["distinguishedname"][0]
            Process-ADGroup -groupDN $groupDN
        }
        else {
            Write-Error "AD group '$Group' not found in default domain."
            return
        }
    }

    # Return the collection of unique AD user objects (as PSObjects built from search result properties)
    return $adUsers.Values
}

Function UserRightsMap {
    if ($global:GlobalBoundParameters.ContainsKey('Verbose')) {
        Write-Host `nArtifact User Rights Map:
        Write-Host -ForegroundColor DarkYellow 'SeInteractiveLogonRight'
    }

    Write-VerboseInfo  -Title "UserRightsMap"
    Write-VerboseInfo  -InputObject "`nArtifact User Rights Map:"
    Write-VerboseInfo  -InputObject "SeInteractiveLogonRight" -ForegroundColor Yellow
    

    AppendRestrictAdminTableData -MergeType 1 -Data 'SeInteractiveLogonRight'
    $MembersAllowed = @()
    $MembersAllowed += ForEach ($member in $Global:Allowed) { Get-ADUsersFromGroup -Group $member }
    
    Write-VerboseInfo  -InputObject "SeDenyInteractiveLogonRight" -ForegroundColor Yellow

    AppendRestrictAdminTableData -MergeType 1 -Data 'SeDenyInteractiveLogonRight'
    $MembersDenied = @()
    $MembersDenied += ForEach ($member in $Global:Denied) { Get-ADUsersFromGroup -Group $member }

    $EffectiveUsers = $MembersAllowed | Where-Object {
        $dn = $_.distinguishedname
        -not ($MembersDenied | Where-Object { $_.distinguishedname -eq $dn })
    }
    return $EffectiveUsers
}

Function Get-AdminEmails {
    $EmailList = $null
    try {
        $EmailList = (([adsisearcher]"(&(sAMAccountType=805306368)(mail=*))").FindAll() | Where-Object { $null -ne $_.Properties.mail })  
    }
    catch {
    }
    ForEach ($EmailItem in $EmailList) {
        If ($EmailItem.Properties.samaccountname -in $Global:PrivilegedUsersAccount) { [PSCustomObject]@{Username = $EmailItem.Properties.samaccountname; Mail = $EmailItem.Properties.mail } }
    }
}

################## ISM FUNCTIONS ####################
Function Get-ISM0445 {
    # if ($global:GlobalBoundParameters.ContainsKey('Verbose')) {
    #     Write-Host ___________________________________________
    #     Write-Host -ForegroundColor DarkYellow ISM-0445
    #     Write-Host -ForegroundColor DarkGray "Privileged users are assigned a dedicated privileged user account to be used solely for duties requiring privileged access."
    #     Write-Host -ForegroundColor DarkGray "Status: Not assessed"
    #     Write-Host -ForegroundColor DarkGray "Findings: Due to technical limitations, this control is not assessed."
    # }
    return [ordered]@{
        Status        = "Not Assessed"
        Findings      = ""
        ShortFindings = "Due to technical limitations, this control is not assessed."
    }
}

Function Get-ISM1883 {
    # if ($global:GlobalBoundParameters.ContainsKey('Verbose')) {
    #     Write-Host ___________________________________________
    #     Write-Host -ForegroundColor DarkYellow ISM-1883
    #     Write-Host -ForegroundColor DarkGray "Description: Privileged user accounts explicitly authorised to access online services are strictly limited to only what is required for users and services to undertake their duties."
    #     Write-Host -ForegroundColor DarkGray "Status: Not assessed"
    #     Write-Host -ForegroundColor DarkGray "Findings: Due to technical limitations, this control is not assessed."
    # }
    return [ordered]@{
        Status        = "Not Assessed"
        Findings      = ""
        ShortFindings = "Due to technical limitations, this control is not assessed."
    }
}

Function Get-ISM1507 {
    # if ($global:GlobalBoundParameters.ContainsKey('Verbose')) {
    #     Write-Host ___________________________________________
    #     Write-Host -ForegroundColor DarkYellow ISM-1507
    #     Write-Host -ForegroundColor DarkGray "Description: Requests for privileged access to systems, applications and data repositories are validated when first requested."
    #     Write-Host -ForegroundColor DarkGray "Status: Not assessed"
    #     Write-Host -ForegroundColor DarkGray "Findings: Due to technical limitations, this control is not assessed."
    # }
    return [ordered]@{
        Status        = "Not Assessed"
        Findings      = ""
        ShortFindings = "This control has been skipped for assessment."
    }
}

Function Get-ISM1175 {
    $hasDataForLocal = ($null -ne $Global:EntraExportPath) -or ($Global:Identity.Context -ne "EntraID")
    $runLocal = $global:GlobalBoundParameters.ContainsKey('LocalDirectory') -and $hasDataForLocal

    if ($runLocal) {
        $Status = ""
        $Findings = ""
        $ShortFindings = " "
        $AdminsWithEmail = Get-AdminEmails
        
        # FIX: Force array context for .Count check
        $count = @($AdminsWithEmail).Count
        
        If ($count -gt 0) {
            $Status = "Ineffective"
            $ShortFindings = "There are $count privileged users with email addresses."
            $Findings = "The following privileged users were found with associated email addresses: $(@($AdminsWithEmail).Username -join ', ')"
        }
        Else {
            $Status = "Effective"
            $ShortFindings = "The device is configured correctly to be compliant."
            $Findings = "No privileged user accounts were detected with associated email addresses on this device."
        }
        $Global:RAArtifact1175 = $AdminsWithEmail | Select-Object @{Label = "Username"; Expression = { $_.Username[0] } }, @{Label = "Mail"; Expression = { $_.Mail[0] } }
        
        # Always return Source data, even in local mode, just in case
        return [ordered]@{
            Status        = $Status
            Findings      = $Findings
            ShortFindings = $ShortFindings
            Source        = @{ "LocalAdministrators" = $Global:RawLocalAdmins }
        }
    }
    else {
        return [ordered]@{
            Status        = "Pending Validation"
            Findings      = "Raw administrator list collected. Server-side analysis required to verify email association."
            ShortFindings = "Pending Server Analysis"
            Source        = @{ "LocalAdministrators" = $Global:RawLocalAdmins }
        }
    }
}


Function Get-ISM1380-StatusFindings {
    $Status = ""
    $Findings = ""
    $ShortFindings = ""

    # --- LEGACY MODE CHECK ---
    $hasDataForLocal = ($null -ne $Global:EntraExportPath) -or ($Global:Identity.Context -ne "EntraID")
    $runLocal = $global:GlobalBoundParameters.ContainsKey('LocalDirectory') -and $hasDataForLocal

    if ($runLocal) {
        # ==========================================
        # LEGACY / LOCAL ANALYSIS LOGIC
        # ==========================================
        
        $privilegedGroupNames = $Global:PrivilegedGroups
        $userResults = @()

        # Loop through each logged-on user
        foreach ($user in $Global:RALoggedOnUsers) {
            # Extract the username (e.g., "INTERNAL\specter.admin" -> "specter.admin")
            $username = ($user -split '\\')[1].Trim()
            $username = $username.Replace('}', '')

            # 1. DIRECT PRIVILEGE CHECK (The Fix)
            #    Check if the user is in the known Privileged Users list first.
            #    This correctly identifies Domain Admins even if they RDP'd in 
            #    (and thus might be missing from SeInteractiveLogonRight cache).
            
            $isPrivileged = $false
            $userPrivilegedGroups = @()

            if ($Global:PrivilegedUsersAccount -contains $username) {
                $isPrivileged = $true
                # We flag them as Privileged immediately.
            }
            
            # 2. CACHE/GROUP ENRICHMENT
            #    Try to find specific group names for the report details.
            $matchedUser = $Global:EffectiveUsers | Where-Object { 
                $_.samaccountname -match "^$username" -or 
                $_.name -match "^$username" -or 
                $_.samaccountname -eq $user 
            } | Select-Object -First 1
            
            # Fallback ADSI lookup if cache missed (e.g. RDP user not in Interactive group)
            if (($null -eq $matchedUser -or $null -eq $matchedUser.memberof) -and $Global:Identity.Context -eq "ActiveDirectory") {
                try {
                    $searcher = [adsisearcher]"(&(objectClass=user)(sAMAccountName=$username))"
                    $searcher.PropertiesToLoad.Add("memberof")
                    $adResult = $searcher.FindOne()
                    if ($adResult) {
                        $groups = $adResult.Properties["memberof"]
                        # Create a synthetic object so the loop below works
                        $matchedUser = [PSCustomObject]@{ samaccountname = $username; memberof = $groups }
                    }
                }
                catch {}
            }

            if ($matchedUser -and $matchedUser.memberof) {
                foreach ($groupDN in $matchedUser.memberof) {
                    foreach ($privGroup in $privilegedGroupNames) {
                        # Case-insensitive match on the Common Name
                        if ($groupDN -match "CN=$([regex]::Escape($privGroup))") {
                            $userPrivilegedGroups += $privGroup
                            $isPrivileged = $true
                        }
                    }
                }
            }
        
            # Determine Status Label
            $statusStr = if ($isPrivileged) { "Privileged" } else { "Unprivileged" }
            
            # If privileged but no specific group found (e.g. via primary group or inheritance), label generically
            if ($isPrivileged -and $userPrivilegedGroups.Count -eq 0) {
                $userPrivilegedGroups += "Privileged Account (Direct/Primary Membership)"
            }

            $groupsStr = if ($userPrivilegedGroups.Count -gt 0) { $userPrivilegedGroups -join ", " } else { "" }
        
            $userResults += [pscustomobject]@{
                Username         = $username
                Status           = $statusStr
                PrivilegedGroups = $groupsStr
            }
        }
        
        # Default: Effective
        $Status = "Effective"
        $ShortFindings = "The device is configured correctly to be compliant."
        $Findings = "Analysis of currently logged-on users confirms that separate privileged and unprivileged operating environments are being maintained."
        
        $Global:RAArtifact1380 = $userResults
        
        # Check for Violations
        
        # Case 1: Privileged OS (Server) has Unprivileged User -> Fail
        If ($Global:PrivilegedOS -and ((($userResults | Where-Object Status -EQ 'Unprivileged' | Measure-Object).count) -gt 0) ) {
            $Status = "Ineffective"
            $Findings = "It was found that unprivileged users are logging onto this privileged device ($($env:COMPUTERNAME))."
            $ShortFindings = "The device is mis-configured and non-compliant. See attached user list."
        }

        # Case 2: Unprivileged OS (Workstation) has Privileged User -> Fail
        If (!$Global:PrivilegedOS -and ((($userResults | Where-Object Status -EQ 'Privileged' | Measure-Object).count) -gt 0) ) { 
            $Status = "Ineffective"
            $Findings = "Privileged users are logging onto this unprivileged device ($($env:COMPUTERNAME))."
            $ShortFindings = "The device is mis-configured and non-compliant. See attached user list."
        }

        $ShortFindings += "`n $(($userResults | Select-Object -First 20 | Format-Table | Out-String) -split "`n" | ForEach-Object { "`t`t" + $_ } | Out-String)"

        return [ordered]@{
            Status        = $Status
            Findings      = $Findings
            ShortFindings = $ShortFindings
            Source        = @{ "LoggedOnUsers" = $Global:RawLoggedOnUsers }
        }
    }
    else {
        # --- SERVER MODE ---
        return [ordered]@{
            Status        = "Pending Validation"
            Findings      = "Raw user session data collected. Server-side analysis required to cross-reference environment type."
            ShortFindings = "Pending Server Analysis"
            Source        = @{ "LoggedOnUsers" = $Global:RawLoggedOnUsers }
        }
    }
}


Function Get-ISM1380 ([String]$ISM1688Result, [String]$ISM1689Result) {
    
    $hasDataForLocal = ($null -ne $Global:EntraExportPath) -or ($Global:Identity.Context -ne "EntraID")
    $runLocal = $global:GlobalBoundParameters.ContainsKey('LocalDirectory') -and $hasDataForLocal

    if ($runLocal) {
        $Status = ""
        $Findings = ""
        $ShortFindings = ""
        
        # Only run the logic if previous controls passed
        IF (($ISM1688Result -eq 'Compliant') -and ($ISM1689Result -eq 'Compliant')) {
            $result = Get-ISM1380-StatusFindings
            $Status = $result.Status
            $Findings = $result.Findings
            $ShortFindings = $result.ShortFindings
        }
        Else {
            $Status = "Ineffective"
            $Findings = "Privilege separation controls (ISM-1688/1689) failed, indicating mixed environment usage."
            $ShortFindings = "The device is mis-configured and non-compliant with the intent of the control."
        }
        return [ordered]@{
            Status        = $Status
            Findings      = $Findings
            ShortFindings = $ShortFindings
        }
    }
    else {
        return [ordered]@{
            Status        = "Pending Validation"
            Findings      = "Raw user session data collected. Server-side analysis required to cross-reference environment type."
            ShortFindings = "Pending Server Analysis"
        }
    }
}

Function Get-ISM1688-StatusFindings {
    $Status = ""
    $Findings = ""
    $ShortFindings = ""
    
    $hasDataForLocal = ($null -ne $Global:EntraExportPath) -or ($Global:Identity.Context -ne "EntraID")
    $runLocal = $global:GlobalBoundParameters.ContainsKey('LocalDirectory') -and $hasDataForLocal

    If ($Global:PrivilegedOS -eq $false) {
        $Status = "Not Applicable"
        $ShortFindings = "The tested device is an unprivileged operating system."
        return [ordered]@{
            Status        = $Status
            Findings      = $Findings
            ShortFindings = $ShortFindings
        }
    }

    if ($runLocal) {
        $NonPrivilegedUsers = $Global:EffectiveUsers | Where-Object {
            # Omit disabled accounts.
            if ($_.useraccountcontrol) {
                $uac = $_.useraccountcontrol[0]
                if (($uac -band 2) -eq 2) { return $false }
            }
            # Check membership groups
            if ($_.memberof) {
                foreach ($groupDN in $_.memberof) {
                    if ($groupDN -match '^CN=([^,]+)') {
                        $groupCN = $matches[1].ToLower()
                        if ($Global:PrivilegedGroups -contains $groupCN) {
                            return $false
                        }
                    }
                }
            }
            return $true
        }
        
        If ($($NonPrivilegedUsers.Count) -gt 0) {
            $Status = "Ineffective"
            $ShortFindings = "$($NonPrivilegedUsers.Count) unprivileged user accounts are able to login."
            return [ordered]@{
                Status        = $Status
                Findings      = $Findings
                ShortFindings = $ShortFindings
            }
        }
        Else {
            $Status = "Effective"
            $ShortFindings = "UnPrivileged users are prevented from loging on to $($env:COMPUTERNAME)."
            return [ordered]@{
                Status        = $Status
                Findings      = $Findings
                ShortFindings = $ShortFindings
            }
        }
    }
    else {
        # --- SERVER MODE ---
        $Status = "Pending Validation"
        $ShortFindings = "Pending Server Analysis"
        $Findings = "Logged-on user list collected. Server analysis required to identify unprivileged accounts."
        
        return [ordered]@{
            Status        = $Status
            Findings      = $Findings
            ShortFindings = $ShortFindings
            Source        = @{
                "LoggedOnUsers" = $Global:RawLoggedOnUsers
            }
        }
    }
}

Function Get-ISM1688 {
    # Logic: Run Local if -LocalDirectory is used AND (We have JSON OR we are in AD/Workgroup)
    $hasDataForLocal = ($null -ne $Global:EntraExportPath) -or ($Global:Identity.Context -ne "EntraID")
    $runLocal = $global:GlobalBoundParameters.ContainsKey('LocalDirectory') -and $hasDataForLocal

    if ($runLocal) {
        If ($Global:PrivilegedOS -eq $false) {
            return 'Compliant'
        }
        Else {
            $NonPrivilegedUsers = $Global:EffectiveUsers | Where-Object {
                # Omit disabled accounts.
                if ($_.useraccountcontrol) {
                    $uac = $_.useraccountcontrol[0]
                    if (($uac -band 2) -eq 2) { return $false }
                }

                # Check membership groups
                if ($_.memberof) {
                    foreach ($groupDN in $_.memberof) {
                        if ($groupDN -match '^CN=([^,]+)') {
                            $groupCN = $matches[1].ToLower()
                            if ($Global:PrivilegedGroups -contains $groupCN) {
                                return $false
                            }
                        }
                    }
                }
                return $true
            }
            
            If ($($NonPrivilegedUsers.Count) -gt 0) {
                $Global:RAArtifact1688 = $NonPrivilegedUsers.Name
                return 'Noncompliant'
            }
            Else {
                return 'Compliant'
            }
        }
    }
    else {
        # --- SERVER MODE ---
        if ($Global:PrivilegedOS -eq $false) {
            return 'Compliant'
        }
        return 'Pending Validation'
    }
}


Function Get-ISM1689-StatusFindings {
    $Status = ""
    $Findings = ""
    $ShortFindings = ""
    
    $hasDataForLocal = ($null -ne $Global:EntraExportPath) -or ($Global:Identity.Context -ne "EntraID")
    $runLocal = $global:GlobalBoundParameters.ContainsKey('LocalDirectory') -and $hasDataForLocal

    If ($Global:PrivilegedOS -eq $true) {
        $Status = "Not Applicable"
        $ShortFindings = "The tested device is a privileged operating system."
        return [ordered]@{
            Status        = $Status
            Findings      = $Findings
            ShortFindings = $ShortFindings
        }
    }

    if ($runLocal) {
        $PrivilegedUsers = $Global:EffectiveUsers | Where-Object {
            # Omit disabled accounts.
            if ($_.useraccountcontrol) {
                $uac = $_.useraccountcontrol[0]
                if (($uac -band 2) -eq 2) { return $false }
            }
    
            $groups = $_.memberof
            if ($groups) {
                foreach ($groupDN in $groups) {
                    if ($groupDN -match '^CN=([^,]+)') {
                        $groupCN = $matches[1].ToLower()
                        if ($Global:PrivilegedGroups -contains $groupCN) {
                            return $true
                        }
                    }
                }
            }
            return $false
        }

        If ($($PrivilegedUsers.Count) -gt 0) {
            $Status = "Ineffective"
            $ShortFindings = "Testing has shown that $($PrivilegedUsers.Count) privileged user accounts have rights to successfully logon."
            $Findings = "Testing has shown that $($PrivilegedUsers.Count) privileged user accounts have rights to successfully logon."
            return [ordered]@{
                Status        = $Status
                Findings      = $Findings
                ShortFindings = $ShortFindings
            }
        }
        Else {
            $Status = "Effective"
            $Findings = "The device is properly configured to comply with an effective RBAC implementation."
            $ShortFindings = "The device is configured correctly to be compliant."
            return [ordered]@{
                Status        = $Status
                Findings      = $Findings
                ShortFindings = $ShortFindings
            }
        }
    }
    else {
        # --- SERVER MODE ---
        $Status = "Pending Validation"
        $ShortFindings = "Pending Server Analysis"
        $Findings = "Logged-on user list collected. Server analysis required to identify privileged accounts."
        
        return [ordered]@{
            Status        = $Status
            Findings      = $Findings
            ShortFindings = $ShortFindings
            Source        = @{
                "LoggedOnUsers" = $Global:RawLoggedOnUsers
            }
        }
    }
}

Function Get-ISM1689 {
    # if ($global:GlobalBoundParameters.ContainsKey('Verbose')) {
    #     Write-Host ___________________________________________
    #     Write-Host -ForegroundColor DarkYellow ISM-1689
    #     Write-Host -ForegroundColor DarkGray "Description: Privileged user accounts (excluding local administrator accounts) cannot logon to unprivileged operating environments."
    # }
    If ($Global:PrivilegedOS -eq $true) {
        # if ($global:GlobalBoundParameters.ContainsKey('Verbose')) {
        #     Write-Host -ForegroundColor DarkGray "Status: Not applicable"
        #     Write-Host -ForegroundColor DarkGray "Findings: The tested device is a privileged operating system."
        # }
        return 'Compliant'
    }
    Else {
        $PrivilegedUsers = $Global:EffectiveUsers | Where-Object {
            # Omit disabled accounts.
            if ($_.useraccountcontrol) {
                $uac = $_.useraccountcontrol[0]
                if (($uac -band 2) -eq 2) { return $false }
            }
    
            $groups = $_.memberof
            if ($groups) {
                foreach ($groupDN in $groups) {
                    # Extract the CN from the DN (e.g., "CN=Domain Admins,...")
                    if ($groupDN -match '^CN=([^,]+)') {
                        $groupCN = $matches[1].ToLower()
                        if ($Global:PrivilegedGroups -contains $groupCN) {
                            return $true
                        }
                    }
                }
            }
            return $false
        }

        If ($($PrivilegedUsers.Count) -gt 0) {
            # if ($global:GlobalBoundParameters.ContainsKey('Verbose')) {
            #     Write-Host "`nArtifact Results:"
            #     Write-host $PrivilegedUsers.Name
            #     $Global:RAArtifact1689 = $PrivilegedUsers.Name
            #     Write-Host `n
            #     Write-Host -ForegroundColor DarkGray "Status: Ineffective"
            #     Write-Host -ForegroundColor DarkGray "Findings:$($PrivilegedUsers.Count) privileged user accounts are able to login."
            # }
            $Global:RAArtifact1689 = $PrivilegedUsers.Name
            return 'Noncompliant'
        }
        Else {
            # if ($global:GlobalBoundParameters.ContainsKey('Verbose')) {
            #     Write-Host -ForegroundColor DarkGray "Status: Effective"
            #     Write-Host -ForegroundColor DarkGray "Findings: Privileged users are prevented from loging on to $($env:COMPUTERNAME)."
            # }
            return 'Compliant'
        }
    }
}

function IsSystem {
    param (
    )
    $currentUser = [Security.Principal.WindowsIdentity]::GetCurrent()
    return $currentUser.Name -eq "NT AUTHORITY\SYSTEM"
}
function IsAdmin {
    param (
    )
    $currentUser = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($currentUser)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function RemoveLogPathAndTask {
    param (
    )
    #Remove legacy items incase script crashed.
    Try { Remove-Item -Path $Global:LogPath -ErrorAction SilentlyContinue }Catch {} #Removes the logfile if its present
    schtasks /delete /tn 'SecurE8UserMode' /f 2>$null | Out-Null #Removes the Task if its present
}

function RemoveLoggedInUsersPath {
    param (
    )
    try {
        Remove-Item -Path  $Global:RALoggedOnUsersPath -Force -ErrorAction Stop
    }
    catch {
        write-host $_
    }
}

function RemoveInteractiveLogonRightPath {
    param (
    )
    try {
        Remove-Item -Path  $Global:SeInteractiveLogonRightPath -Force -ErrorAction Stop
    }
    catch {
        write-host $_
    }
    try {
        Remove-Item -Path  $Global:SeDenyInteractiveLogonRightPath -Force -ErrorAction Stop
    }
    catch {
        write-host $_
    }
}


function Get-DefaultRestrictAdministrativePrivilegesInfo {
    param()
    $Status = "Not Assessed"
    $Findings = "Due to technical limitations, this control is not assessed."
    $ShortFindings = "Due to technical limitations, this control is not assessed."
    $controlResult = [ordered]@{
        Status        = $Status
        Findings      = $Findings
        ShortFindings = $ShortFindings
    }

    $RAInfo = [PSCustomObject]@{
        RestrictAdministrativePrivileges = [PSCustomObject]@{
            "ISM-1507"  = $controlResult
            "ISM-0445"  = $controlResult
            "ISM-1175"  = $controlResult
            "ISM-1883"  = $controlResult
            "ISM-1380"  = $controlResult
            "ISM-1688"  = $controlResult
            "ISM-1689"  = $controlResult
            "Artifacts" = $null
        }
        Error                            = $null
    }

    return  $RAInfo 
}

function ReadRestrictAdministrativePrivilegesInfo() {
    param (
        [Switch]$RemoveAfterRead
    )
    $RAObject = $null
    $RAObject = $Global:RestrictAdministrativePrivilegesInfo
    return $RAObject     
}


function CheckRestrictAdministrativePrivilegesLimitations {
    param (
    )
    if ($Controls.Contains("ResAdmin") -or $Controls.Contains("RA")) {
        $RAObject = ReadRestrictAdministrativePrivilegesInfo
        if (![string]::IsNullOrEmpty($RAObject.Error)) {
            Write-Host $RAObject.Error -ForegroundColor Red
            if ([string]::IsNullOrEmpty($Global:ISMUrlAffectedText)) {
                $Global:ISMUrlAffectedText = $RAObject.Error
            }
            else {
                $Global:ISMUrlAffectedText += "`n$($RAObject.Error)"
            }
        }
    }
}
function Write-RestrictAdministrativePrivilegesInfo {
    param([object]$ObjectData)
    $Global:RestrictAdministrativePrivilegesInfo = $ObjectData
}

function Set-PrivilegedOS {
    param (
    )
    If (((Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion") | Select-Object -Property ProductName).ProductName -match 'Server') { 
        $Global:PrivilegedOS = $true
    }
    If (($global:GlobalBoundParameters.ContainsKey('Server'))) {
        $Global:PrivilegedOS = $true
    }
    If (($global:GlobalBoundParameters.ContainsKey('Workstation'))) {
        $Global:PrivilegedOS = $false
    }
    Write-VerboseInfo -Title "Set-PrivilegedOS PrivilegedOS: $Global:PrivilegedOS"
}


function ReadComputerRSOP {
    $Global:ComputerRSOP = $null
    $tempFile = "$Global:TempPathRoot\ComputerRSOP.html"
    if ([System.IO.File]::Exists($tempFile)) {
        $Global:ComputerRSOP = ([IO.File]::ReadAllBytes($tempFile))
        try {
            [System.IO.File]::Delete($tempFile)
        }
        catch {
        }
    }
}

#read files that where wrotten by the System-Mode script
function RunUserRequiredFunctions {
    Write-VerboseInfo -InputObject "ReadLoggedInUsers - ReadComputerRSOP" -Title "RunUserRequiredFunctions"
    ReadLoggedInUsers
    ReadComputerRSOP
}

Function Start-UserMode {
    Write-VerboseInfo -InputObject "Collecting information for Restrict Administrative Privileges" -Title "Start-UserMode"
    RunUserRequiredFunctions

    # --- FIX: Reload PrivilegedGroups directly from metadata.txt to be 100% sure ---
    try {
        if (Test-Path "$PSScriptRoot\metadata.txt") {
            $metaJson = Get-Content "$PSScriptRoot\metadata.txt" -Raw | ConvertFrom-Json
            $Global:PrivilegedGroups = $metaJson.PrivilegedGroups
        }
        # Normalize: Trim and Lowercase for comparison
        $Global:PrivilegedGroups = $Global:PrivilegedGroups | ForEach-Object { $_.Trim().ToLower() } | Where-Object { $_ -ne "" }
    }
    catch {
        Write-VerboseInfo -InputObject "Error loading PrivilegedGroups: $($_.Exception.Message)" -ForegroundColor Red
    }

    # --- Populate Raw Data Globals for Server-Side Analysis ---
    $Global:RawLoggedOnUsers = $Global:RALoggedOnUsers 
    
    try {
        $localAdmins = Get-LocalGroupMember -Group "Administrators" -ErrorAction SilentlyContinue
        $Global:RawLocalAdmins = @($localAdmins | ForEach-Object { 
                if ($_.PrincipalSource -eq "ActiveDirectory") { $_.Name } 
                elseif ($_.ObjectClass -eq "User") { $_.Name } 
                else { $_.Name }
            })
    }
    catch { $Global:RawLocalAdmins = @() }
    # ---------------------------------------------------------------

    $Global:Identity = Get-DeviceIdentity
    Write-VerboseInfo -InputObject "Identity Context: $($Global:Identity.Context)" -Title "Environment Check"

    $RAInfo = Get-DefaultRestrictAdministrativePrivilegesInfo

    Try {
        If (-not (Test-Path $Global:SeInteractiveLogonRightPath)) {
            (Get-AccountsWithUserRight @('SeInteractiveLogonRight')).account | Out-File $Global:SeInteractiveLogonRightPath
            (Get-AccountsWithUserRight @('SeDenyInteractiveLogonRight')).account | Out-File $Global:SeDenyInteractiveLogonRightPath
        }
    }
    catch {
        Write-VerboseInfo -InputObject "Insufficient privileges detected. The Restrict Administrative Privileges strategy requires an elevated context and will not be assessed." -Title "Start-UserMode" -ForegroundColor Red
        $RAInfo.Error = "Insufficient privileges detected. The Restrict Administrative Privileges strategy requires an elevated context and will not be assessed."
        Write-RestrictAdministrativePrivilegesInfo -ObjectData $RAInfo
        return   
    }
    If (Get-WmiObject -Query "select * from Win32_OperatingSystem where ProductType='2'") {
        Write-VerboseInfo -InputObject "Restrict Administrative Privileges strategy cannot be executed on a Domain Controller." -Title "Start-UserMode" -ForegroundColor Red
        $RAInfo.Error = "Insufficient privileges detected. The Restrict Administrative Privileges strategy requires an elevated context and will not be assessed."
        Write-RestrictAdministrativePrivilegesInfo -ObjectData $RAInfo
        return
    }

    ############## START OF USER MODE ###############
    $Global:Allowed = Get-Content $Global:SeInteractiveLogonRightPath -ErrorAction SilentlyContinue | Where-Object { $_.Trim() -ne "" }
    $Global:Denied = Get-Content $Global:SeDenyInteractiveLogonRightPath  -ErrorAction SilentlyContinue | Where-Object { $_.Trim() -ne "" }

    "Done" | Out-File $Global:LogPath 

    If ($Global:Allowed.length -ne 0) {
        Set-PrivilegedOS
        
        # --- Determine Entra Export Path Globally ---
        $Global:EntraExportPath = $null
        if (Test-Path "$PSScriptRoot\EntraExport.json") { $Global:EntraExportPath = "$PSScriptRoot\EntraExport.json" }
        elseif (Test-Path "$Global:TempPathRoot\EntraExport.json") { $Global:EntraExportPath = "$Global:TempPathRoot\EntraExport.json" }

        # --- BRANCH LOGIC: ENTRA ID VS ACTIVE DIRECTORY VS WORKGROUP ---
        Switch ($Global:Identity.Context) {
            
            "EntraID" {
                Write-VerboseInfo -InputObject "Running in Entra ID Mode" -ForegroundColor Cyan
                
                UserRightsMap | Out-Null

                $jsonExists = ($null -ne $Global:EntraExportPath)
                $isLocalMode = $global:GlobalBoundParameters.ContainsKey('LocalDirectory')

                if ($jsonExists) {
                    $AllEntraUsers = Get-EntraDataAsADObjects -JsonPath $Global:EntraExportPath
                    $Global:EffectiveUsers = @()
                    $Global:PrivilegedUsersAccount = @()

                    foreach ($user in $AllEntraUsers) {
                        $isPrivileged = $false
                        foreach ($groupDN in $user.memberof) {
                            if ($groupDN -match 'CN=([^,]+)') {
                                $groupName = $matches[1].ToLower()
                                if ($Global:PrivilegedGroups -contains $groupName) {
                                    $isPrivileged = $true
                                    $Global:PrivilegedUsersAccount += $user.samaccountname
                                    break
                                }
                            }
                        }
                        if ($isPrivileged) { $Global:EffectiveUsers += $user }
                    }
                }
                elseif ($isLocalMode) {
                    Write-VerboseInfo -InputObject "FATAL: LocalDirectory switch used but 'EntraExport.json' not found." -ForegroundColor Red
                    $RAInfo.Error = "Entra Joined device detected, but offline export data is missing for Local Analysis."
                    Write-RestrictAdministrativePrivilegesInfo -ObjectData $RAInfo
                    return
                }
                else {
                    Write-VerboseInfo -InputObject "Server-Side Analysis Mode: EntraExport.json not present. Skipping local enrichment." -ForegroundColor Gray
                }
            }

            "ActiveDirectory" {
                Write-VerboseInfo -InputObject "Running in Active Directory Mode (ADSI)" -ForegroundColor Cyan
                
                $UsersInDomainUsersSearcher = ([adsisearcher]"(&(objectclass=user)(primarygroupid=513))")
                $UsersInDomainUsersSearcher.PageSize = 1000
                $UsersInDomainUsers = $null
                try {
                    $UsersInDomainUsers = $UsersInDomainUsersSearcher.FindAll()
                }
                catch {}
                
                $Global:PrivilegedUsersAccount = ForEach ($Group in $Global:PrivilegedGroups) {
                    ($UsersInDomainUsers | Where-Object { $_.Properties.memberof -match ($Group.Substring(0, $Group.Length - 1)) }).Properties.samaccountname
                }

                # Standard AD User Rights Map
                $Global:EffectiveUsers = UserRightsMap

            }
            
            "Workgroup" {
                Write-VerboseInfo -InputObject "Workgroup detected. Mapping Local User Rights."
                
                if ($null -eq $Global:PrivilegedGroups) {
                    $Global:PrivilegedGroups = @("Administrators")
                }
                $Global:EffectiveUsers = UserRightsMap
            }
        }
        # --- END BRANCH LOGIC ---
        
        Write-VerboseInfo -InputObject "RestrictAdminTableData" -Title "Start-UserMode - RestrictAdminTableData" -ForegroundColor Blue 
        
        $ism1707 = Get-ISM1507
        $ism0445 = Get-ISM0445

        $ISM1689Compliant = Get-ISM1689
        $ism1689 = Get-ISM1689-StatusFindings

        $ISM1688Compliant = Get-ISM1688
        $ism1688 = Get-ISM1688-StatusFindings

        $ism1380 = Get-ISM1380 -ISM1688Result $ISM1688Compliant -ISM1689Result $ISM1689Compliant
        $ism1883 = Get-ISM1883
        $ism1175 = Get-ISM1175

        if (($null -ne $Global:RAArtifact1175) -or ($null -ne $Global:RAArtifact1688) -or ($null -ne $Global:RAArtifact1689) -or ($null -ne $Global:RAArtifact1380)) {
            $Global:RestrictAdminArtifacts = @{}
            $Global:RestrictAdminArtifacts = [PSCustomObject]@{
                "ISM-1175" = $Global:RAArtifact1175
                "ISM-1883" = $Global:RAArtifact1688
                "ISM-1689" = $Global:RAArtifact1689
                "ISM-1380" = $Global:RAArtifact1380
            }
        }
        else {
            $Global:RestrictAdminArtifacts = $null
        }

        $RAInfo.RestrictAdministrativePrivileges."ISM-1507" = $ism1707
        $RAInfo.RestrictAdministrativePrivileges."ISM-0445" = $ism0445
        $RAInfo.RestrictAdministrativePrivileges."ISM-1175" = $ism1175
        $RAInfo.RestrictAdministrativePrivileges."ISM-1883" = $ism1883
        $RAInfo.RestrictAdministrativePrivileges."ISM-1380" = $ism1380
        $RAInfo.RestrictAdministrativePrivileges."ISM-1688" = $ism1688
        $RAInfo.RestrictAdministrativePrivileges."ISM-1689" = $ism1689
        $RAInfo.RestrictAdministrativePrivileges."Artifacts" = $Global:RestrictAdminArtifacts
        Write-RestrictAdministrativePrivilegesInfo -ObjectData $RAInfo
    }
}

function CreateComputerRSOP {
    param ()
    $fileComputerRSOP = "$Global:TempPathRoot\ComputerRSOP.html"
    try {
        [System.IO.File]::Delete($fileComputerRSOP)
    }
    catch {
    }
    Start-Process -FilePath "gpresult.exe" -ArgumentList "/H $fileComputerRSOP /scope computer" -WindowStyle Hidden
}

function SaveLoggedInUsers {
    param (
    )
    try {
        $loggedOnUsers = Get-Process -IncludeUserName |
        Select-Object -Unique UserName |
        Where-Object { $_ -match $env:USERDOMAIN }
        $loggedOnUsers | ConvertTo-Json | Out-File -LiteralPath $Global:RALoggedOnUsersPath -Encoding UTF8
    }
    catch {
    }
}

function ReadLoggedInUsers {
    param (
    )
    try {
        $Global:RALoggedOnUsers = Get-Content -LiteralPath $Global:RALoggedOnUsersPath -ErrorAction Stop | ConvertFrom-Json
    }
    catch {
    }
}

function RunAdminRequiredFunctions {
    Write-VerboseInfo -InputObject "CreateComputerRSOP - SaveLoggedInUsers" -Title "RunAdminRequiredFunctions"
    CreateComputerRSOP
    SaveLoggedInUsers
}


function GetUserNameForTask {
    param (
    )

    # 1. Define P/Invoke for WTSEnumerateSessions
    $WtsApi32 = @'
            using System;
            using System.Runtime.InteropServices;
            using System.Collections.Generic;

            public class WtsApi
            {
                [DllImport("wtsapi32.dll", SetLastError = true)]
                public static extern bool WTSEnumerateSessions(
                    IntPtr hServer,
                    uint Reserved,
                    uint Version,
                    ref IntPtr ppSessionInfo,
                    ref uint pCount);

                [DllImport("wtsapi32.dll")]
                public static extern void WTSFreeMemory(IntPtr pMemory);

                public enum WTS_CONNECTSTATE_CLASS
                {
                    WTSActive,
                    WTSConnected,
                    WTSConnectQuery,
                    WTSShadow,
                    WTSDisconnected,
                    WTSIdle,
                    WTSListen,
                    WTSReset,
                    WTSDown,
                    WTSInit
                }

                [StructLayout(LayoutKind.Sequential)]
                public struct WTS_SESSION_INFO
                {
                    public uint SessionId;
                    [MarshalAs(UnmanagedType.LPStr)]
                    public string pWinStationName;
                    public WTS_CONNECTSTATE_CLASS State;
                }

                public static List<uint> GetActiveSessionIds()
                {
                    var activeIds = new List<uint>();
                    IntPtr pSessionInfo = IntPtr.Zero;
                    uint count = 0;

                    if (WTSEnumerateSessions(IntPtr.Zero, 0, 1, ref pSessionInfo, ref count))
                    {
                        int dataSize = Marshal.SizeOf(typeof(WTS_SESSION_INFO));
                        long current = (long)pSessionInfo;

                        for (int i = 0; i < count; i++)
                        {
                            WTS_SESSION_INFO si = (WTS_SESSION_INFO)Marshal.PtrToStructure((IntPtr)current, typeof(WTS_SESSION_INFO));
                            current += dataSize;

                            // We only care about 'Active' sessions (State == 0)
                            if (si.State == WTS_CONNECTSTATE_CLASS.WTSActive)
                            {
                                activeIds.Add(si.SessionId);
                            }
                        }
                        WTSFreeMemory(pSessionInfo);
                    }
                    return activeIds;
                }
            }
'@

    if (!$Global:UseSecurE8Utils) {
        try {
            Add-Type -TypeDefinition $WtsApi32 -ErrorAction SilentlyContinue
        }
        catch { }
    }

    $User = $null

    # 2. Get ALL Active Session IDs (Console + RDP) via API
    #    This returns a list of integers, e.g., (1, 2)
    $CandidateSessionIds = [WtsApi]::GetActiveSessionIds()

    # 3. Resolve User: Check WMI for explorer.exe in these sessions
    foreach ($Id in $CandidateSessionIds) {
        try {
            # Find explorer.exe running specifically in this Session ID
            $ExplorerProc = Get-WmiObject -Class Win32_Process -Filter "Name='explorer.exe' AND SessionId=$Id" -ErrorAction SilentlyContinue | Select-Object -First 1

            if ($ExplorerProc) {
                $OwnerInfo = $ExplorerProc.GetOwner()
                if ($OwnerInfo.ReturnValue -eq 0) {
                    # Construct the fully qualified name (DOMAIN\User or AzureAD\User)
                    $User = "$($OwnerInfo.Domain)\$($OwnerInfo.User)"
                    break # Found valid user, stop looking
                }
            }
        }
        catch { }
    }

    # 4. Fallback: If running interactively manually, use current identity
    if ([string]::IsNullOrEmpty($User)) {
        $CurrentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
        if ($CurrentUser -notmatch "AUTHORITY\\SYSTEM|NETWORK SERVICE|LOCAL SERVICE") {
            $User = $CurrentUser
        }
    }

    # 5. Final Fallback: CIM Instance
    if ([string]::IsNullOrEmpty($User)) {
        $User = (Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction SilentlyContinue).UserName
    }

    if ([string]::IsNullOrEmpty($User)) {
        Write-Error "Could not determine an interactive user/domain to register the task."
        return
    }

    return $User

}


Function Start-SystemMode {
    Write-VerboseInfo -Title "Start-SystemMode"
    RunAdminRequiredFunctions
    Try {

        try {
            Log-Debug "Get-AccountsWithUserRight-SeInteractiveLogonRight"
            (Get-AccountsWithUserRight @('SeInteractiveLogonRight')).account | Out-File $Global:SeInteractiveLogonRightPath
        }
        catch {
            Log-Error "$($_ | Out-String)"
        }
        try {
            Log-Debug "Get-AccountsWithUserRight-SeDenyInteractiveLogonRight"
            (Get-AccountsWithUserRight @('SeDenyInteractiveLogonRight')).account | Out-File $Global:SeDenyInteractiveLogonRightPath
        }
        catch {
            Log-Error "$($_ | Out-String)"
        }
        
        
        
        $argumentsForward = @()
        $global:GlobalBoundParameters.Keys | ForEach-Object {
            If ($global:GlobalBoundParameters[$_].GetType().Name -eq "SwitchParameter") {
                $argumentsForward += "-$_"
            }
    
            If ($global:GlobalBoundParameters[$_].GetType().Name -eq "String[]") {
                if ($_ -eq "Directory") {
                    $argumentsForward += "-$_"
                    foreach ($dir in $global:GlobalBoundParameters[$_]) {
                        $argumentsForward += "`"$($dir -replace '\\$', '')`""
                    }
                }
                else {
                    $argumentsForward += "-$_"
                    $argumentsForward += "`"$($global:GlobalBoundParameters[$_] -Join ",")`""
                }
                
            }
    
            If ($global:GlobalBoundParameters[$_].GetType().Name -eq "String") {
                $argumentsForward += "-$_"
                $argumentsForward += @("`"$($global:GlobalBoundParameters[$_])`"")
            }
        }


        $isHidden = $global:GlobalBoundParameters.ContainsKey('AcceptEULA')
        $arguments = @("-ExecutionPolicy", "Bypass" , "-NoProfile" , "-NoLogo", "-WindowStyle")
        if ($isHidden) {
            $arguments += @("Hidden")
            $arguments = @("--headless", "powershell.exe") + $arguments
        }
        else {
            $arguments += @("Normal")
            $arguments += @("-NoExit")
        }
        $arguments += @("-File", "`"$Global:ScriptPath`"") + $argumentsForward + @("-UserMode") 
        
        # $desktopPath=[Environment]::GetFolderPath("Desktop") + "\arguments.txt"
        # $arguments | Out-File -FilePath $desktopPath
        # notepad.exe $desktopPath
        # exit
        $arguments = $arguments -join " "
        Log-Info "Try Relaunch Powershell with -UserMode will run with the following arguments:`n$arguments"
        if ($isHidden) {
            $Action = New-ScheduledTaskAction -Execute "C:\Windows\System32\conhost.exe" -Argument $arguments
        }
        else {
            $Action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument $arguments
        }
        $Trigger = New-ScheduledTaskTrigger -Once -At (Get-Date (Get-Date).AddSeconds(2) -Format hh:mm:sstt)
        $User = GetUserNameForTask
        Log-Info "Powershell UsernameTask=$User"

        # Register the task to run as the current logged-in user
        $task = Register-ScheduledTask -TaskName "SecurE8UserMode" -Action $Action -Trigger $Trigger -User $User -RunLevel Limited
        Log-Info "Task: $($task | Out-String)"
        
        #wait till Allow and Deny files are read to delete because they were create with admin righs
        $timeout = 30  # Maximum time to wait (in seconds)
        $interval = 2   # Check every 2 seconds
        # Start the timer
        $startTime = Get-Date
        # Loop until the file exists or the timeout is reached
        while (-not (Test-Path $Global:LogPath)) {
            #Write-host ([Math]::Round(((Get-Date) - $startTime).TotalSeconds, 0)) seconds taken

            # Check if the timeout has been reached
            if (((Get-Date) - $startTime).TotalSeconds -ge $timeout) {
                if ($global:GlobalBoundParameters.ContainsKey('Verbose')) {
                    Write-Host "File not found within the timeout period."
                }
                break
            }
            if ($global:GlobalBoundParameters.ContainsKey('Verbose')) {
                Write-Host  "`rChecking For $Global:LogPath" -NoNewLine
            }
            # Wait for the defined interval
            Start-Sleep -Seconds $interval
        }

        RemoveInteractiveLogonRightPath #need admin to delete these files
        RemoveLoggedInUsersPath #need admin to delete these files
        Try { Remove-Item -Path $Global:LogPath -ErrorAction SilentlyContinue }Catch {} #Removes the logfile if its present
    
    }
    Catch {
        Write-Error $_
        Log-Error "$($_ | Out-String)"
    }
}

#@note Test-M1-Restrict-Administrative-Privileges
function Test-M1-Restrict-Administrative-Privileges {
    [CmdletBinding()]
    param()
    Write-VerboseInfo -Title "Test-M1-Restrict-Administrative-Privileges"


    #TODO REMOVE @audit-issue REMOVE 
    # $Global:RestrictAdminTableData = Get-Content -LiteralPath "H:\Danyfirex\Proyectos\20240414-PeterN\ACVT\20250418-Auditor\20250418-OLD\UserRights45.txt" | ConvertFrom-Json

    
    $ism1507 = GetISMOverride -Control "RestrictAdministrativePrivileges" -ISM "ISM-1507"
    $ism0445 = GetISMOverride -Control "RestrictAdministrativePrivileges" -ISM "ISM-0445"
    $ism1175 = GetISMOverride -Control "RestrictAdministrativePrivileges" -ISM "ISM-1175"
    $ism1883 = GetISMOverride -Control "RestrictAdministrativePrivileges" -ISM "ISM-1883"
    $ism1380 = GetISMOverride -Control "RestrictAdministrativePrivileges" -ISM "ISM-1380"
    $ism1688 = GetISMOverride -Control "RestrictAdministrativePrivileges" -ISM "ISM-1688"
    $ism1689 = GetISMOverride -Control "RestrictAdministrativePrivileges" -ISM "ISM-1689"

    CaptureRequiredSitesArtifacts -Control "RestrictAdministrativePrivileges" -DataISM ([PSCustomObject]@{
            "ISM-1507" = $ism1507
            "ISM-0445" = $ism0445
            "ISM-1175" = $ism1175
            "ISM-1883" = $ism1883
            "ISM-1380" = $ism1380
            "ISM-1688" = $ism1688
            "ISM-1689" = $ism1689
        })

    #ML2 properties
    $NotAssessed = [ordered]@{
        Status        = 'Not Assessed'
        Findings      = 'This ML2/ML3 control was not assessed by this version of the collector.'
        ShortFindings = 'Not Assessed'
    }

    $ism1647 = $NotAssessed
    $ism1648 = $NotAssessed
    $ism1687 = $NotAssessed
    $ism1387 = $NotAssessed
    $ism1685 = $NotAssessed
    $ism1509 = $NotAssessed
    $ism1650 = $NotAssessed
    $ism1815 = $NotAssessed
    $ism1906 = $NotAssessed
    $ism1228 = $NotAssessed
    $ism0123 = $NotAssessed
    $ism0140 = $NotAssessed
    $ism1819 = $NotAssessed
    
    if (($ism1507) -and ($ism0445) -and ($ism1175) -and ($ism1883) -and ($ism1380) -and ($ism1688) -and ($ism1689)) {
        $resultdata = [PSCustomObject]@{
            "ISM-1507"  = $ism1507
            "ISM-0445"  = $ism0445
            "ISM-1175"  = $ism1175
            "ISM-1883"  = $ism1883
            "ISM-1380"  = $ism1380
            "ISM-1688"  = $ism1688
            "ISM-1689"  = $ism1689
            "Artifacts" = $null
        }

        if ($global:GlobalBoundParameters.ContainsKey('ML2')) {
            $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1647" -Value $ism1647
            $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1648" -Value $ism1648
            $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1687" -Value $ism1687
            $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1387" -Value $ism1387
            $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1685" -Value $ism1685
            $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1509" -Value $ism1509
            $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1650" -Value $ism1650
            $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1815" -Value $ism1815
            $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1906" -Value $ism1906
            $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1228" -Value $ism1228
            $resultData | Add-Member -MemberType NoteProperty -Name "ISM-0123" -Value $ism0123
            $resultData | Add-Member -MemberType NoteProperty -Name "ISM-0140" -Value $ism0140
            $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1819" -Value $ism1819
        }
        return $resultdata
    }
    $RAObject = (ReadRestrictAdministrativePrivilegesInfo -RemoveAfterRead).RestrictAdministrativePrivileges
    if (!$RAObject) {
        $RAObject = (Get-DefaultRestrictAdministrativePrivilegesInfo).RestrictAdministrativePrivileges
    }
    

    #     #test data for the artifacts
    #     $Global:RestrictAdminTableData = Get-Content -LiteralPath "H:\Danyfirex\Proyectos\20240414-PeterN\ACVT\20250418-Auditor\20250418-OLD\UserRights45.txt" | ConvertFrom-Json
    #     #create random dummy PSObject with UserName|Email
    #     $emailData = @()
    #     foreach($i  in @(1..30)) {
    #         $emailData += [PSCustomObject]@{
    #             UserName = "User$i"
    #             Email    = "user$i@gmail.com"
    #         }
    #     }
    
    #     $Global:RAArtifact1175 = $emailData
    #     # Create PSObject for RAArtifact1380
    # $Global:RAArtifact1380 = @(
    #     [PSCustomObject]@{ User = "user1" }
    #     [PSCustomObject]@{ User = "user2" }
    #     [PSCustomObject]@{ User = "user3" }
    #     [PSCustomObject]@{ User = "user4" }
    #     [PSCustomObject]@{ User = "user5" }
    # )

    # # Create PSObject for RAArtifact1688
    # $Global:RAArtifact1688 = @(
    #     [PSCustomObject]@{ User = "Nonuser6" }
    #     [PSCustomObject]@{ User = "Nonuser7" }
    #     [PSCustomObject]@{ User = "Nonuser8" }
    #     [PSCustomObject]@{ User = "Nonuser9" }
    #     [PSCustomObject]@{ User = "Nonuser10" }
    # )

    $Global:RestrictAdminArtifacts = [PSCustomObject]@{
        "ISM-1175" = $Global:RAArtifact1175 #AdminsWithEmail
        "ISM-1883" = $Global:RAArtifact1688 #NonPrivilegedUsers
        "ISM-1689" = $Global:RestrictAdminTableData #$Global:RAArtifact1689 #PrivilegedUsers
        "ISM-1380" = $Global:RAArtifact1380 #Users
    }
    
    $mapArtifactType = @{
        "ISM-1175" = @{ Type = "AdminsWithEmail" ; FileType = ".csv" ; Description = "Admins with Email" }
        "ISM-1883" = @{ Type = "NonPrivilegedUsers"; FileType = ".csv" ; Description = "NonPrivilegedUsers" }
        "ISM-1689" = @{ Type = "UserRightsMap"; FileType = ".html" ; Description = "PrivilegedUsers" }
        "ISM-1380" = @{ Type = "Users"; FileType = ".csv" ; Description = "Users Group Details" }
    }

    #create artifacts
    $artifactsData = @()

    foreach ($ismKey in $mapArtifactType.Keys) {
        $artifactValue = $Global:RestrictAdminArtifacts.$ismKey
        if ($null -ne $artifactValue) {
            $artifactInfo = $mapArtifactType[$ismKey]
            # $artifactsData += (Write-FileAndMoveCAD  -Content ($Results | ConvertTo-Json -Compress) -Type "ACVTReport" -FileType ".json" -Description "Application Control Report" )
            #is user Right do something special
            if ($artifactInfo.Type -eq "UserRightsMap") {
                $artifactValue = (CreateResAdminUserRightsHtml $artifactValue)
            }
            else {
                $artifactValue = ($artifactValue | ConvertTo-Csv -NoTypeInformation)
            }
            $artifactObject = Write-FileAndMoveCAD  -Content $artifactValue -Type $artifactInfo.Type -FileType $artifactInfo.FileType -Description $artifactInfo.Description
            $artifactsData += $artifactObject
        }
    }

    #append Artifacts to RA PSObject
    $RAObject | Add-Member -MemberType NoteProperty -Name "Artifacts" -Value $artifactsData -Force




    if ($ism1507) {
        $RAObject."ISM-1507" = $ism1507
    }

    if ($ism0445) {
        $RAObject."ISM-0445" = $ism0445
    }

    if ($ism1175) {
        $RAObject."ISM-1175" = $ism1175
    }

    if ($ism1883) {
        $RAObject."ISM-1883" = $ism1883
    }

    if ($ism1380) {
        $RAObject."ISM-1380" = $ism1380
    }

    if ($ism1688) {
        $RAObject."ISM-1688" = $ism1688
    }

    if ($ism1689) {
        $RAObject."ISM-1689" = $ism1689
    }

    $resultData = $RAObject

    #ML2 properties
    if ($global:GlobalBoundParameters.ContainsKey('ML2')) {
        $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1647" -Value $ism1647
        $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1648" -Value $ism1648
        $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1687" -Value $ism1687
        $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1387" -Value $ism1387
        $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1685" -Value $ism1685
        $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1509" -Value $ism1509
        $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1650" -Value $ism1650
        $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1815" -Value $ism1815
        $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1906" -Value $ism1906
        $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1228" -Value $ism1228
        $resultData | Add-Member -MemberType NoteProperty -Name "ISM-0123" -Value $ism0123
        $resultData | Add-Member -MemberType NoteProperty -Name "ISM-0140" -Value $ism0140
        $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1819" -Value $ism1819
    }

    return $resultData
}

function Set-ConsoleCenterScreen {
    param (
    )
    $sourceConsoleCenter = @"
    using System;
    using System.Runtime.InteropServices;
    using System.Drawing;
    
    public class WinAPI2 {
        // Import GetConsoleWindow from kernel32.dll
        [DllImport("kernel32.dll")]
        public static extern IntPtr GetConsoleWindow();
    
        [DllImport("user32.dll")]
        public static extern bool GetWindowRect(IntPtr hWnd, ref RECT lpRect);
    
        [DllImport("user32.dll")]
        public static extern bool MoveWindow(IntPtr hWnd, int x, int y, int nWidth, int nHeight, bool bRepaint);
    
        [DllImport("user32.dll")]
        public static extern IntPtr GetDesktopWindow();
    
        [DllImport("user32.dll")]
        public static extern IntPtr GetDC(IntPtr hWnd);
    
        [DllImport("gdi32.dll")]
        public static extern int GetDeviceCaps(IntPtr hdc, int nIndex);
    
        // Define RECT structure
        [StructLayout(LayoutKind.Sequential)]
        public struct RECT {
            public int Left;
            public int Top;
            public int Right;
            public int Bottom;
        }
    
        public const int HORZRES = 8;
        public const int VERTRES = 10;
    }
"@

    if (!$Global:UseSecurE8Utils) {
        try {
            Add-Type $sourceConsoleCenter
        }
        catch {
        }
    }

    try {
        $consoleWindow = [WinAPI2]::GetConsoleWindow()

        if ($consoleWindow -eq [IntPtr]::Zero) {
            Write-Host "This is not a native PowerShell console window."
            return
        }

        $hdc = [WinAPI2]::GetDC([WinAPI2]::GetDesktopWindow())
        $screenWidth = [WinAPI2]::GetDeviceCaps($hdc, [WinAPI2]::HORZRES)
        $screenHeight = [WinAPI2]::GetDeviceCaps($hdc, [WinAPI2]::VERTRES)

        $rect = New-Object WinAPI+RECT
        [void][WinAPI2]::GetWindowRect($consoleWindow, [ref]$rect)
        $windowWidth = $rect.Right - $rect.Left
        $windowHeight = $rect.Bottom - $rect.Top

        $newX = ($screenWidth - $windowWidth) / 2
        $newY = ($screenHeight - $windowHeight) / 2

        [void][WinAPI2]::MoveWindow($consoleWindow, $newX, $newY, $windowWidth, $windowHeight, $true)    
    }
    catch {
    }

}

function Set-Console {
    try {
        $Host.UI.RawUI.WindowTitle = "SecurE8 Collector"
    }
    catch {}
    try {
        Set-ConsoleStyle
    }
    catch {}
    try {
        $windowSize = $Host.UI.RawUI.WindowSize
        $windowSize.Width = 120  # Adjust width if needed
        $windowSize.Height = 50  # Set height to 50 lines
        $Host.UI.RawUI.WindowSize = $windowSize
    }
    catch {}

}

function Get-PrivilegedGroups {
    param (
    )
    try {
        $dataprivGroups = Get-Content -Path "$Global:ScriptPathRoot\metadata.txt" -ErrorAction Stop | ConvertFrom-Json
        $Global:PrivilegedGroups = $dataprivGroups.PrivilegedGroups
    }
    catch {
    }

}


function RelaunchMeAsUserMode {
    param (
    )
    $argumentsForward = @()
    $global:GlobalBoundParameters.Keys | ForEach-Object {
        If ($global:GlobalBoundParameters[$_].GetType().Name -eq "SwitchParameter") {
            $argumentsForward += "-$_"
        }

        If ($global:GlobalBoundParameters[$_].GetType().Name -eq "String[]") {
            if ($_ -eq "Directory") {
                $argumentsForward += "-$_"
                foreach ($dir in $global:GlobalBoundParameters[$_]) {
                    $argumentsForward += "`"$($dir -replace '\\$', '')`""
                }
            }
            else {
                $argumentsForward += "-$_"
                $argumentsForward += "`"$($global:GlobalBoundParameters[$_] -Join ",")`""
            }
            
        }

        If ($global:GlobalBoundParameters[$_].GetType().Name -eq "String") {
            $argumentsForward += "-$_"
            $argumentsForward += @("`"$($global:GlobalBoundParameters[$_])`"")
        }
    }
    # $global:GlobalBoundParameters.ContainsKey('AcceptEULA')
    $isHidden = $global:GlobalBoundParameters.ContainsKey('AcceptEULA')
    $arguments = @("-ExecutionPolicy", "Bypass" , "-NoProfile" , "-NoLogo", "-WindowStyle")
    if ($isHidden) {
        $arguments += @("Hidden")
    }
    else {
        $arguments += @("Normal")
        $arguments += @("-NoExit")
    }
    $arguments += @( "-File", "`"$Global:ScriptPath`"") + @("-UserMode") + $argumentsForward
    
    
    # $desktopPath=[Environment]::GetFolderPath("Desktop") + "\arguments.txt"
    # $arguments | Out-File -FilePath $desktopPath
    # notepad.exe $desktopPath
    # exit
    Start-Process -FilePath "powershell.exe" -WindowStyle $(if ($isHidden) { "Hidden" }else { "Normal" }) -ArgumentList $arguments 
}

function ShouldRelaunchWithReducedPrivileges {
    [CmdletBinding()]
    param()
    Log-Info "ShouldRelaunchWithReducedPrivileges"
    Write-VerboseInfo -InputObject "$($Controls | Out-String)" -Title "ShouldRelaunchWithReducedPrivileges - Controls" -BackgroundColor Blue

    #globals used in Restrict Administrative Privileges
    $Global:RestrictAdminTableData = @()
    $Global:RestrictAdministrativePrivilegesInfo = $null
    $Global:PrivilegedOS = $false
    $Global:PrivilegedGroups = $null
    $Global:EffectiveUsers = $null
    $Global:Allowed = $null
    $Global:Denied = $null
    $Global:RestrictAdminArtifacts = $null
    $Global:RAArtifact1175 = $null
    $Global:RAArtifact1380 = $null
    $Global:RAArtifact1688 = $null
    $Global:RAArtifact1689 = $null

    #for ISM-1380
    $Global:RALoggedOnUsers = $null
    $Global:RALoggedOnUsersPath = "$Global:TempPathRoot\LoggedOnUsers.txt"

    
    $Global:LogPath = "$Global:TempPathRoot\InteractiveLogonRight-OK.txt" 
    $Global:ScriptPath = $PSCommandPath
    $Global:SeInteractiveLogonRightPath = "$Global:TempPathRoot\SeInteractiveLogonRight.txt"
    $Global:SeDenyInteractiveLogonRightPath = "$Global:TempPathRoot\SeDenyInteractiveLogonRight.txt"
    
    Write-VerboseInfo -InputObject "$($global:GlobalBoundParameters  | Out-String)" -Title "ShouldRelaunchWithReducedPrivileges - GlobalBoundParameters" -BackgroundColor Blue

    RemoveLogPathAndTask
    Log-Info "Get-PrivilegedGroups"
    Get-PrivilegedGroups

    if ($UserMode.IsPresent -or (!(IsAdmin))) {
        if ($UserMode.IsPresent) {
            Write-VerboseInfo -Title "ShouldRelaunchWithReducedPrivileges - Normal Mode - UserMode = $($UserMode.IsPresent)"
            Log-Info "ShouldRelaunchWithReducedPrivileges - Normal Mode - UserMode = $($UserMode.IsPresent)"
        }
        else {
            Write-VerboseInfo -Title "ShouldRelaunchWithReducedPrivileges - Normal Mode - UserMode = $($UserMode.IsPresent)"
            Log-Info "ShouldRelaunchWithReducedPrivileges - Normal Mode - UserMode = $($UserMode.IsPresent)"
        }
        #its Running from the task as normal user or running without admin right so go as normal
        if ($UserMode.IsPresent) {
            Start-UserMode
        }
        else {
            Write-VerboseInfo -Title "ShouldRelaunchWithReducedPrivileges - Relaunch Me As UserMode"
            Log-Info "ShouldRelaunchWithReducedPrivileges - Relaunch Me As UserMode"
            RelaunchMeAsUserMode
            exit
        }
        
    }
    else {
        Write-VerboseInfo -Title "ShouldRelaunchWithReducedPrivileges - Running as Admin - Relaunch me as Normal User"
        Log-Info "ShouldRelaunchWithReducedPrivileges - Running as Admin - Relaunch me as Normal User"
        #execute all required amind rutines and relaunch me as normal user
        Start-SystemMode
        exit
    }


}

function CheckForTemplate {
    [CmdletBinding()]
    param()
    if (!$global:IsSingleDevice) {
        return $true
    }
    $template = "$Global:ScriptPathRoot\Report_Template.docx"
    if (Test-Path $template) {
        return $true
    }
    else {
        return $false
    }
}


function Get-OfficeAppDisplayName {
    param (
        [string]$OfficeApp
    )
    $officeExecutablesInfo = @{
        "EXCEL.EXE"    = "Excel"
        "MSACCESS.EXE" = "Access"
        "POWERPNT.EXE" = "PowerPoint"
        "WINWORD.EXE"  = "Word"
        "VISIO.EXE"    = "Visio"
        "MSPUB.EXE"    = "Publisher"
        "WINPROJ.EXE"  = "MS Project"

    }
    return $officeExecutablesInfo[$OfficeApp]
}

function Get-OfficeInstalled {
    [CmdletBinding()]
    param([hashtable]$OfficeExecutablesInfo)
    #get office installed
    $regUnistall = "HKLM:\SOFTWARE\Microsoft\Office\ClickToRun", "HKLM:\SOFTWARE\Wow6432node\Microsoft\Windows\CurrentVersion\Uninstall",
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"

    $officeExecutables = @($OfficeExecutablesInfo.Keys)

    $officeVersionInstalled = @(($regUnistall | Foreach-Object {
    ( Get-ItemProperty "${_}\*"  -ErrorAction SilentlyContinue ) | Where-Object {
        ($_.DisplayName -match "Microsoft Office" -and $_.DisplayVersion) -or ($_.InstallationPath -match "Microsoft Office" -and $_.VersionToReport -and $_.PSChildName -eq "Configuration")
                } |
                Select-Object @{
                    n = "InstallLocation"; e = { $(if ($null -ne $_.InstallLocation) { $_.InstallLocation } else { $_.InstallationPath }) } 
                },
                @{
                    n = "Version"; e = { ([System.Version]$(if ($null -ne $_.VersionToReport) { $_.VersionToReport } else { $_.DisplayVersion })).Major } 
                } 
            } | Select-Object -Unique))

    #get office version and apps installed
    $OfficeInstalleds = foreach ($office in $officeVersionInstalled) {
        $officeAppFiles = @(((Get-ChildItem -Path $office.InstallLocation -Filter "*.exe"  -Recurse -ErrorAction SilentlyContinue) | Where-Object( { $_.Name -in $officeExecutables })).FullName)
        if (($PSBoundParameters.ContainsKey("Verbose")) -and ($PSBoundParameters.Verbose -eq $true)) {
            Write-Host "APPS: $($officeAppFiles -join "`n")" -ForegroundColor DarkMagenta
        }
        $apps =
        $officeExecutables | ForEach-Object {
            @{
                $_.Replace(".EXE", "") = @{
                    Installed = (($officeAppFiles -match $_).Count -gt 0)
                    Details   = ""
                    Result    = $null
                }
            }
        }
        #office isntalled with apps details
        [PSCustomObject]@{
            OfficeVersion = $office.Version
            Apps          = $apps
        }
    }
    
    Return $OfficeInstalleds
}

function Test-IsOfficeInstalled() {
    [CmdletBinding()]
    param (
    )
    $officeExecutablesInfo = @{
        "EXCEL.EXE"    = "Excel"
        "MSACCESS.EXE" = "Access"
        "POWERPNT.EXE" = "PowerPoint"
        "WINWORD.EXE"  = "Word"
        "VISIO.EXE"    = "Visio"
        "MSPUB.EXE"    = "Publisher"
        "WINPROJ.EXE"  = "MS Project"
    }
    $OfficeInstalleds = Get-OfficeInstalled -OfficeExecutablesInfo $officeExecutablesInfo  -Verbose:$(if ($PSBoundParameters.Verbose.IsPresent) { $true } else { $false })
    return $OfficeInstalleds
}

function CheckForWordAndExcel {
    [CmdletBinding()]
    param()

    $Affected = [System.Collections.Hashtable]::Synchronized(@{})
    $Affected.Word = $null
    $Affected.Excel = $null
    $powershell = [PowerShell]::Create()
    $RunSpace = [Runspacefactory]::CreateRunspace()
    $RunSpace.ApartmentState = "STA"
    [void]$RunSpace.Open()
    $RunSpace.SessionStateProxy.SetVariable('Affected', $Affected)
    $powershell.Runspace = $RunSpace
    [void]$powershell.AddScript({
            $oWord = $null
            $oExcel = $null
            try {
                $oWord = New-Object -ComObject Word.Application
                Start-Sleep -Milliseconds 500
                $oWord.Quit()
                [void][System.Runtime.Interopservices.Marshal]::ReleaseComObject($oWord)
                $oWord = $true
            }
            catch {
                $oWord = $null
            }
            try {
                $oExcel = New-Object -ComObject Excel.Application
                Start-Sleep -Milliseconds 500
                $oExcel.Quit()
                [void][System.Runtime.Interopservices.Marshal]::ReleaseComObject($oExcel)
                $oExcel = $true
            }
            catch {
                $oExcel = $null
            }
    
            $Affected.Word = $oWord
            $Affected.Excel = $oExcel
    
        })
        
    $asyncResult = $powershell.BeginInvoke()


    $spinner = @('\', '|', '/', '-')
    $i = 0
    while ($true) {
        Write-Host "Checking for prerequisites " $spinner[$i] -NoNewline
        [Console]::Out.Flush()
        Start-Sleep -Milliseconds 200
        Write-Host "`r" -NoNewline
        $i = ($i + 1) % $spinner.Length
        if ($asyncResult.IsCompleted) {
            break
        }
    }

    $oWord = $Affected.Word
    $oExcel = $Affected.Excel
    if (!(CheckForTemplate)) {
        if ([string]::IsNullOrEmpty($Global:ISMUrlAffectedTextConsole)) {
            $Global:ISMUrlAffectedTextConsole = "The template file is missing. Report generation will be unavailable."
        }
        else {
            $Global:ISMUrlAffectedTextConsole += "`nThe template file is missing. Report generation will be unavailable."
        }
    }
    if ($null -eq $oWord) {
        if ([string]::IsNullOrEmpty($Global:ISMUrlAffectedTextConsole)) {
            $Global:ISMUrlAffectedTextConsole = "Microsoft Word is not installed - Report generation will be unavailable."
        }
        else {
            $Global:ISMUrlAffectedTextConsole += "`nMicrosoft Word is not installed - Report generation will be unavailable."
        }
        
    }
    if ($null -eq $oExcel) {
        if ([string]::IsNullOrEmpty($Global:ISMUrlAffectedTextConsole)) {
            $Global:ISMUrlAffectedTextConsole = "Microsoft Excel is not installed. This will result in incomplete outputs." 
        }
        else {
            $Global:ISMUrlAffectedTextConsole += "`nMicrosoft Excel is not installed. This will result in incomplete outputs." 
        }
        if ([string]::IsNullOrEmpty($Global:ISMUrlAffectedText)) {
            $Global:ISMUrlAffectedText = "Microsoft Excel is not installed. This will result in incomplete outputs."
        }
        else {
            $Global:ISMUrlAffectedText += "`nMicrosoft Excel is not installed. This will result in incomplete outputs." 
        }
    }
}

function CheckForRequiredURLsConnectionAndWordExcel {
    [CmdletBinding()]
    param()
    
    $Affected = [System.Collections.Hashtable]::Synchronized(@{})
    $Affected.ISMUrlAffected = $null
    $Affected.ISMUrlAffectedText = ""
    $Affected.ISMUrlAffectedTextConsole = ""
    $powershell = [PowerShell]::Create()
    $RunSpace = [Runspacefactory]::CreateRunspace()
    $RunSpace.ApartmentState = "STA"
    [void]$RunSpace.Open()
    $RunSpace.SessionStateProxy.SetVariable('Affected', $Affected)
    $powershell.Runspace = $RunSpace
    [void]$powershell.AddScript({
            function CheckForRequiredURLsConnection {
                [CmdletBinding()]
                param()
                $session = New-Object Microsoft.PowerShell.Commands.WebRequestSession
                $session.UserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0.0.0 Safari/537.36"
        
                $header = @{
                    "method"                    = "GET"
                    "scheme"                    = "https"
                    "accept"                    = "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7"
                    "accept-encoding"           = "gzip, deflate, br, zstd"
                    "accept-language"           = "en-US,en;q=0.9"
                    "priority"                  = "u=0, i"
                    "sec-ch-ua"                 = "`"Microsoft Edge`";v=`"135`", `"Not-A.Brand`";v=`"8`", `"Chromium`";v=`"135`""
                    "sec-ch-ua-mobile"          = "?0"
                    "sec-ch-ua-platform"        = "`"Windows`""
                    "sec-fetch-dest"            = "document"
                    "sec-fetch-mode"            = "navigate"
                    "sec-fetch-site"            = "none"
                    "sec-fetch-user"            = "?1"
                    "upgrade-insecure-requests" = "1"
                }
        
                $urlsStart = [PSCustomObject]@{
                    "https://api.msrc.microsoft.com/cvrf/v2.0/updates" = [ordered]@{OK = $false; affectedISM = @("ISM-1701", "ISM-1702", "ISM-1877", "ISM-1694", "ISM-1695") }
                    "https://chromiumdash.appspot.com"                 = [ordered]@{OK = $false; affectedISM = @("ISM-1691") }
                    "https://learn.microsoft.com"                      = [ordered]@{OK = $false; affectedISM = @("ISM-1691") }
                    "https://secure8audit.com.au"                      = [ordered]@{OK = $false; affectedISM = @("ISM-1485") }
                    "https://www.adobe.com"                            = [ordered]@{OK = $false; affectedISM = @("ISM-1691", "ISM-1704") }
                    "https://www.catalog.update.microsoft.com"         = [ordered]@{OK = $false; affectedISM = @("Artifacts") }
                }
        
                foreach ($key in $urlsStart.PSObject.Properties.Name) {
                    $statusCode = 0
                    try {
                        try {
                            $statusCode = (Invoke-WebRequest -Uri $key -UseBasicParsing -WebSession $session -Headers $header -TimeoutSec 5).StatusCode
                        }
                        catch {
                            #ignore
                        }
                        if ($statusCode -ne 200 -and $key -eq "https://www.adobe.com") {
                            $session = New-Object Microsoft.PowerShell.Commands.WebRequestSession
                            $session.UserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36"
                            $request = Invoke-WebRequest -UseBasicParsing -Uri $key `
                                -WebSession $session `
                                -Headers @{
                                "authority"                 = "www.adobe.com"
                                "method"                    = "GET"
                                "path"                      = "/"
                                "scheme"                    = "https"
                                "accept"                    = "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7"
                                "accept-encoding"           = "gzip, deflate, br, zstd"
                                "accept-language"           = "en-US,en;q=0.9"
                                "priority"                  = "u=0, i"
                                "sec-ch-ua"                 = "`"Google Chrome`";v=`"141`", `"Not?A_Brand`";v=`"8`", `"Chromium`";v=`"141`""
                                "sec-ch-ua-mobile"          = "?0"
                                "sec-ch-ua-platform"        = "`"Windows`""
                                "sec-fetch-dest"            = "document"
                                "sec-fetch-mode"            = "navigate"
                                "sec-fetch-site"            = "none"
                                "sec-fetch-user"            = "?1"
                                "upgrade-insecure-requests" = "1"
                            }
                            if ($request.StatusCode -eq 200) {
                                $statusCode = 200
                            }
                        }

                        if ($statusCode -eq 200) {
                            $urlsStart.$key.OK = $true
                        }
                    }
                    catch {
                    }
                }
        
                #check if any of the url status is not OK
                $urlsFailed = @($urlsStart.PSObject.Properties.Name | Where-Object { $urlsStart.$_.OK -eq $false })
                $text = ""
                if ($urlsFailed) {
                    if ($urlsFailed.Count -eq 1) {
                        $text = "Unable to connect to:`n $(@($urlsFailed | ForEach-Object {"`thttps://$(([System.Uri]$_).Host)"}) -join "`n")`nTo avoid issues, we recommend whitelisting this domain."
                        Write-Host $text -ForegroundColor Red
                        $Affected.ISMUrlAffectedTextConsole = $text  
                    }
                    else {
                        $text = "Unable to connect to:`n $(@($urlsFailed | ForEach-Object {"`thttps://$(([System.Uri]$_).Host)"}) -join "`n")`nTo avoid issues, we recommend whitelisting these domains."
                        Write-Host $text  -ForegroundColor Red
                        $Affected.ISMUrlAffectedTextConsole = $text  
                    }
                    $Affected.ISMUrlAffectedText = "The following technical limitations have been identified.`n$text"
                }
        
                $Affected.ISMUrlAffected = $urlsStart
        
            }
            CheckForRequiredURLsConnection
        })
    
    $asyncResult = $powershell.BeginInvoke()
    
    $spinner = @('\', '|', '/', '-')
    $i = 0
    while ($true) {
        Write-Host "Checking for prerequisites " $spinner[$i] -NoNewline
        [Console]::Out.Flush()
        Start-Sleep -Milliseconds 200
        Write-Host "`r" -NoNewline
        $i = ($i + 1) % $spinner.Length
        if ($asyncResult.IsCompleted) {
            break
        }
    }
    [void]$powershell.EndInvoke($asyncResult)
    $Global:ISMUrlAffected = $Affected.ISMUrlAffected
    $Global:ISMUrlAffectedText = $Affected.ISMUrlAffectedText
    $Global:ISMUrlAffectedTextConsole = $Affected.ISMUrlAffectedTextConsole
    CheckForWordAndExcel
    Write-Host "                                   "
    if (![string]::IsNullOrEmpty($Global:ISMUrlAffectedTextConsole)) {
        Write-Host $Global:ISMUrlAffectedTextConsole  -ForegroundColor Red 
    }
}



function CheckISMIsAffectedByURLConnection {
    param (
        [string]$ISM
    )
    
    return ($Global:ISMUrlAffected.PSObject.Properties.Name |
        Where-Object { ($Global:ISMUrlAffected.$_.affectedISM -contains $ISM) -and ($Global:ISMUrlAffected.$_.OK -eq $false) }).Count -ne 0
}

function CheckForActiveDirectory {
    param ()

    # 1. Determine Context (if not already determined)
    if ($null -eq $Global:Identity) {
        $Global:Identity = Get-DeviceIdentity
    }

    Switch ($Global:Identity.Context) {
        "ActiveDirectory" {
            # Original Logic: We ARE domain joined, so we SHOULD be able to talk to AD.
            $isActiveDirectory = $false
            try {
                # Try to find the current user in AD
                $value = ([adsisearcher]"samaccountname=$($env:USERNAME)").FindOne()
                $isActiveDirectory = $true
            }
            catch {}

            if (!$isActiveDirectory) {
                $msg = "Unable to connect to Active Directory - It is recommended to run as a domain user."
                Write-Host $msg -ForegroundColor Red
                
                # Add to the Limitation Text for the report
                if ([string]::IsNullOrEmpty($Global:ISMUrlAffectedText)) {
                    $Global:ISMUrlAffectedText = $msg
                }
                else {
                    $Global:ISMUrlAffectedText += "`n$msg"
                }
            }
        }

        "EntraID" {
            # Logic Change: Don't check ADSI. Check for the Export JSON instead.
            $jsonPath = "$PSScriptRoot\EntraExport.json"
            
            if (-not (Test-Path $jsonPath)) {
                $msg = "Entra Joined Device detected, but 'EntraExport.json' is missing. Cloud audit checks will be limited."
                Write-Host $msg -ForegroundColor Yellow
                
                # Add to the Limitation Text for the report
                if ([string]::IsNullOrEmpty($Global:ISMUrlAffectedText)) {
                    $Global:ISMUrlAffectedText = $msg
                }
                else {
                    $Global:ISMUrlAffectedText += "`n$msg"
                }
            }
            else {
                Write-VerboseInfo -InputObject "Entra Export found. Active Directory connectivity check skipped."
            }
        }

        "Workgroup" {
            # Logic Change: Workgroups cannot contact AD. Suppress the error entirely.
            Write-VerboseInfo -InputObject "Workgroup detected. Active Directory connectivity check skipped."
        }
    }
}

Function Get-ConsoleAsHtml {

    ############################################################################################################
    # Get-ConsoleAsHtml.ps1
    #
    # The script captures console screen buffer up to the current cursor position and returns it in HTML format.
    #
    # Returns: UTF8-encoded string.
    #
    # Example:
    #
    # $htmlFileName = "$env:temp\ConsoleBuffer.html"
    # .\Get-ConsoleAsHtml | out-file $htmlFileName -encoding UTF8
    # $null = [System.Diagnostics.Process]::Start("$htmlFileName")
    #

    # The Windows PowerShell console host redefines DarkYellow and DarkMagenta colors and uses them as defaults.
    # The redefined colors do not correspond to the color names used in HTML, so they need to be mapped to digital color codes.
    #

    function Normalize-HtmlColor ($color) {
        if ($color -eq "DarkYellow") { $color = "#eeedf0" }
        if ($color -eq "DarkMagenta") { $color = "#012456" }
        return $color
    }

    # Create an HTML span from text using the named console colors.
    #
    function Make-HtmlSpan ($text, $forecolor = "DarkYellow", $backcolor = "DarkMagenta") {
        $forecolor = Normalize-HtmlColor $forecolor
        $backcolor = Normalize-HtmlColor $backcolor

        # You can also add font-weight:bold tag here if you want a bold font in output.
        return "<span style='font-family:Courier New;color:$forecolor;background:$backcolor'>$text</span>"
    }

    # Generate an HTML span and append it to HTML string builder
    #
    function Append-HtmlSpan {
        $spanText = $spanBuilder.ToString()
        $spanHtml = Make-HtmlSpan $spanText $currentForegroundColor $currentBackgroundColor
        $null = $htmlBuilder.Append($spanHtml)
    }

    # Append line break to HTML builder
    #
    function Append-HtmlBreak {
        $null = $htmlBuilder.Append("<br>")
    }

    # Initialize the HTML string builder.
    $htmlBuilder = new-object system.text.stringbuilder
    $null = $htmlBuilder.Append("<pre style='MARGIN: 0in 10pt 0in;line-height:normal';font-size:10pt>")

    # Grab the console screen buffer contents using the Host console API.
    $bufferWidth = $host.ui.rawui.BufferSize.Width
    $bufferHeight = $host.ui.rawui.CursorPosition.Y
    $rec = new-object System.Management.Automation.Host.Rectangle 0, 0, ($bufferWidth - 1), $bufferHeight
    $buffer = $host.ui.rawui.GetBufferContents($rec)

    # Iterate through the lines in the console buffer.
    for ($i = 0; $i -lt $bufferHeight; $i++) {
        $spanBuilder = new-object system.text.stringbuilder

        # Track the colors to identify spans of text with the same formatting.
        $currentForegroundColor = $buffer[$i, 0].Foregroundcolor
        $currentBackgroundColor = $buffer[$i, 0].Backgroundcolor

        for ($j = 0; $j -lt $bufferWidth; $j++) {
            $cell = $buffer[$i, $j]

            # If the colors change, generate an HTML span and append it to the HTML string builder.
            if (($cell.ForegroundColor -ne $currentForegroundColor) -or ($cell.BackgroundColor -ne $currentBackgroundColor)) {
                Append-HtmlSpan

                # Reset the span builder and colors.
                $spanBuilder = new-object system.text.stringbuilder
                $currentForegroundColor = $cell.Foregroundcolor
                $currentBackgroundColor = $cell.Backgroundcolor
            }

            # Substitute characters which have special meaning in HTML.
            switch ($cell.Character) {
                '>' { $htmlChar = '&gt;' }
                '<' { $htmlChar = '&lt;' }
                '&' { $htmlChar = '&amp;' }
                default {
                    $htmlChar = $cell.Character
                }
            }

            $null = $spanBuilder.Append($htmlChar)
        }

        Append-HtmlSpan
        Append-HtmlBreak
    }

    # Append HTML ending tag.
    $null = $htmlBuilder.Append("</pre>")

    return $htmlBuilder.ToString()

}


function GetListPrivilegedGroups {
    param (
    )
    $PrivilegedGroups = @'
    Administrators
    Domain Admins
    Enterprise Admins
    Schema Admins
    Account Operators
    Backup Operators
    Print Operators
    Server Operators
    DNSAdmins
    DHCP Administrators
    Hyper-V Administrators
    Network Configuration Operators
    Exchange Organization Administrators
    Exchange Recipient Administrators
    SharePoint Farm Administrators
    SQL Server Administrators
    File Server Administrators
    Group Policy Administrators
    Certificate Service Administrators
    Remote Desktop Services Administrators
    Local Administrators
    Service Account Administrators
    Active Directory Administrators
    Application Administrators
    Privileged Access Management Admins
    IT Infrastructure Administrators
    Network Operations Administrators
    Security Administrators
    Incident Response Administrators
    Compliance Administrators
    Virtualization Administrators
    Remote Management Administrators
    Terminal Server Administrators
    Cloud Management Administrators
    Windows Update Services Administrators
    Print Management Administrators
    Backup and Recovery Administrators
    Patch Management Administrators
    Data Center Administrators
    Privileged Remote Access Users
    Enterprise Security Administrators
    SIEM Administrators
    Security Operations Center Administrators
    LAPS Administrators
    Network Security Administrators
    Storage Administrators
    Application Support Administrators
    Risk Management Administrators
    IT Operations Administrators
    Change Management Administrators
    Group Policy Creator Owners
    Enterprise Key Admins
    Key Admins
'@.Split("`n")

    $PrivilegedGroups = $PrivilegedGroups | Where-Object { $_ -ne "" -and $_ -ne $null } | foreach-object { $_.Trim().Replace("`r", "").Replace("`n", "") }
    return $PrivilegedGroups
}
function InitializeMetadata {
    param (
    )
    try {
        $global:ObjMetadata = Get-Content -Path "$Global:ScriptPathRoot\metadata.txt" -ErrorAction Stop | ConvertFrom-Json
    }
    catch {
        if ([System.IO.File]::Exists("$Global:ScriptPathRoot\metadata.txt")) {
            Write-Host "The metadata.txt structure is invalid. Please review and ensure it follows the correct format." -ForegroundColor Red
            return
        }
        else {
            Write-Host "metadata.txt not found - created with default values. Please review and update as needed." -ForegroundColor Yellow
        }
    }
    if (![System.IO.File]::Exists("$Global:ScriptPathRoot\metadata.txt")) {

        $ismDefaultwithFile = [PSCustomObject]@{
            "Status"        = ""#"Not Assessed"
            "Justification" = ""#"Due to technical limitations, this control is not assessed."
            "Artifacts"     = [PSCustomObject]@{
                "File1" = ""
                "File2" = ""
                "File3" = ""
            }
        }
        $privilegedGroups = GetListPrivilegedGroups
        $ismDefault = [PSCustomObject]@{
            "Status"        = ""
            "Justification" = ""
            "Artifacts"     = [PSCustomObject]@{
                "File1" = ""
                "File2" = ""
                "File3" = ""
            }
        }

        $global:ObjMetadata = [PSCustomObject]@{
            "Customer Name"    = "CustomerName"
            "Address"          = "Address"
            "Contact Name"     = "ContactName"
            "Contact Email"    = "ContactEmail"
            "Classification"   = "Official"
            "PrivilegedGroups" = $privilegedGroups
            "Overrides"        = [PSCustomObject]@{
                "ApplicationControl"               = [PSCustomObject]@{
                    "ISM-0843" = $ismDefault
                    "ISM-1870" = $ismDefault
                    "ISM-1657" = $ismDefault
                }
                "RestrictMicrosoftOfficeMacros"    = [PSCustomObject]@{
                    "ISM-1671" = $ismDefault
                    "ISM-1488" = $ismDefault
                    "ISM-1672" = $ismDefault
                    "ISM-1489" = $ismDefault
                }
                "UserApplicationHardening"         = [PSCustomObject]@{
                    "ISM-1654" = $ismDefault
                    "ISM-1486" = $ismDefault
                    "ISM-1485" = $ismDefault
                    "ISM-1585" = $ismDefault
                }
                "PatchOperatingSystems"            = [PSCustomObject]@{
                    "ISM-1807" = $ismDefault
                    "ISM-1808" = $ismDefault
                    "ISM-1701" = $ismDefault
                    "ISM-1702" = $ismDefault
                    "ISM-1877" = $ismDefault
                    "ISM-1694" = $ismDefault
                    "ISM-1695" = $ismDefault
                    "ISM-1501" = $ismDefault
                }
                "PatchApplications"                = [PSCustomObject]@{
                    "ISM-1807" = $ismDefault
                    "ISM-1808" = $ismDefault
                    "ISM-1698" = $ismDefault
                    "ISM-1699" = $ismDefault
                    "ISM-1876" = $ismDefault
                    "ISM-1690" = $ismDefault
                    "ISM-1691" = $ismDefault
                    "ISM-1905" = $ismDefault
                    "ISM-1704" = $ismDefault
                }
                "RestrictAdministrativePrivileges" = [PSCustomObject]@{
                    "ISM-1507" = $ismDefault
                    "ISM-0445" = $ismDefault
                    "ISM-1175" = $ismDefault
                    "ISM-1883" = $ismDefault
                    "ISM-1380" = $ismDefault
                    "ISM-1688" = $ismDefault
                    "ISM-1689" = $ismDefault
                }
                "MultifactorAuthentication"        = [PSCustomObject]@{
                    "ISM-1504" = $ismDefaultwithFile
                    "ISM-1679" = $ismDefaultwithFile
                    "ISM-1680" = $ismDefaultwithFile
                    "ISM-1892" = $ismDefaultwithFile
                    "ISM-1893" = $ismDefaultwithFile
                    "ISM-1681" = $ismDefaultwithFile
                    "ISM-1401" = $ismDefaultwithFile
                }
                "RegularBackup"                    = [PSCustomObject]@{
                    "ISM-1511" = $ismDefaultwithFile
                    "ISM-1810" = $ismDefaultwithFile
                    "ISM-1811" = $ismDefaultwithFile
                    "ISM-1515" = $ismDefaultwithFile
                    "ISM-1812" = $ismDefaultwithFile
                    "ISM-1814" = $ismDefaultwithFile
                }
            }
        }

        $global:ObjMetadata | ConvertTo-Json -Depth 30 | Out-File -FilePath "$Global:ScriptPathRoot\metadata.txt"
    }
    
    $global:ObjMetadata = Get-Content -Path "$Global:ScriptPathRoot\metadata.txt" | ConvertFrom-Json
    $global:ObjMetadata | Add-Member -Name "Month 202x" -Type NoteProperty -Value (Get-Date).ToString("MMM yyyy")
}


function GetISMOverride {
    [CmdletBinding()]
    param (
        [string]$Control,
        [string]$ISM,
        [switch]$DisplayIgnoringOverride
    )
    $validStatusRegExp = "^(Not Assessed|Effective|Alternate Control|Ineffective|No Visibility|Not Implemented|Not Applicable)"
    $status = $global:ObjMetadata."Overrides".$Control.$ISM.Status
    $findings = $global:ObjMetadata."Overrides".$Control.$ISM.Justification
    if ([string]::IsNullOrEmpty($status)) {
        return $null
    }
    Write-VerboseInfo -InputObject "Status: $status`nJustification: $findings" -Title "GetISMOverride - $Control - $ISM" -ForegroundColor Blue
    if ($status -notmatch $validStatusRegExp) {
        if ($DisplayIgnoringOverride.IsPresent) {
            Write-Host "$ISM - Unknown status value found in metadata.txt, ignoring override." -ForegroundColor Red
        }
        return $null
    }

    return [ordered]@{
        Status        = $status
        Findings      = ""
        ShortFindings = $findings
    }

}

function DisplayWrongISMOverride {
    [CmdletBinding()]
    param (
    )
    $controls = $global:ObjMetadata."Overrides".PSObject.Properties.Name
    foreach ($control in $controls) {
        $controlISMs = $global:ObjMetadata."Overrides".$control.PSObject.Properties.Name
        foreach ($ism in $controlISMs) {
            GetISMOverride -Control $control -ISM $ism -DisplayIgnoringOverride | Out-Null
        }
    }
}

function Update-Summary {
    param (
        [object]$Summary,
        [int]$CursorTop
    )

    if ((IsISE) -or (IsVSCode)) {
        Write-Host "+------------------------------------------------------------------------------------------+"
        Write-Host "|$("Application Control Check Status".PadRight(90))|" 
        Write-Host "+------------------------------------------------------------------------------------------+" 
        Write-Host "|$("Checked $($Summary.EXE.Checked) directories for executable execution".PadRight(90))|"
        Write-Host "|$("Checked $($Summary.PS1.Checked) directories for PowerShell execution".PadRight(90))|" 
        Write-Host "|$("Checked $($Summary.DLL.Checked) directories for library execution".PadRight(90))|" 
        Write-Host "|$("Checked $($Summary.BAT.Checked) directories for batch execution".PadRight(90))|"
        Write-Host "|$("Checked $($Summary.VBS.Checked) directories for VBS execution".PadRight(90))|"
        Write-Host "|$("Checked $($Summary.MSI.Checked) directories for MSI execution".PadRight(90))|"
        Write-Host "|$("Found $($Summary.EXE.Allowing) directories allowing executable execution".PadRight(90))|" 
        Write-Host "|$("Found $($Summary.EXE.NotAllowing) directories not allowing executable execution".PadRight(90))|" 
        Write-Host "|$("Found $($Summary.PS1.Allowing) directories allowing PowerShell execution".PadRight(90))|" 
        Write-Host "|$("Found $($Summary.PS1.NotAllowing) directories not allowing PowerShell execution".PadRight(90))|" 
        Write-Host "|$("Found $($Summary.DLL.Allowing) directories allowing library execution".PadRight(90))|" 
        Write-Host "|$("Found $($Summary.DLL.NotAllowing) directories not allowing library execution".PadRight(90))|" 
        Write-Host "|$("Found $($Summary.BAT.Allowing) directories allowing batch execution".PadRight(90))|" 
        Write-Host "|$("Found $($Summary.BAT.NotAllowing) directories not allowing batch execution".PadRight(90))|" 
        Write-Host "|$("Found $($Summary.VBS.Allowing) directories allowing VBS execution".PadRight(90))|" 
        Write-Host "|$("Found $($Summary.VBS.NotAllowing) directories not allowing VBS execution".PadRight(90))|"
        Write-Host "|$("Found $($Summary.MSI.Allowing) directories allowing MSI execution".PadRight(90))|" 
        Write-Host "|$("Found $($Summary.MSI.NotAllowing) directories not allowing MSI execution".PadRight(90))|" 
        Write-Host "+------------------------------------------------------------------------------------------+"
    }
    else {
        try {
            [Console]::SetCursorPosition(0, $CursorTop);
            Write-Host "+------------------------------------------------------------------------------------------+" -NoNewline
            [Console]::SetCursorPosition(0, $CursorTop + 1);
            Write-Host "|$("Application Control Check Status".PadRight(90))|" -NoNewline
            [Console]::SetCursorPosition(0, $CursorTop + 2);
            Write-Host "+------------------------------------------------------------------------------------------+" -NoNewline
            [Console]::SetCursorPosition(0, $CursorTop + 3);
            Write-Host "|$("Checked $($Summary.EXE.Checked) directories for executable execution".PadRight(90))|" -NoNewline
            [Console]::SetCursorPosition(0, $CursorTop + 4);
            Write-Host "|$("Checked $($Summary.PS1.Checked) directories for PowerShell execution".PadRight(90))|" -NoNewline
            [Console]::SetCursorPosition(0, $CursorTop + 5);
            Write-Host "|$("Checked $($Summary.DLL.Checked) directories for library execution".PadRight(90))|" -NoNewline
            [Console]::SetCursorPosition(0, $cursortop + 6);
            Write-Host "|$("Checked $($Summary.BAT.Checked) directories for batch execution".PadRight(90))|" -NoNewline
            [Console]::SetCursorPosition(0, $CursorTop + 7);
            Write-Host "|$("Checked $($Summary.VBS.Checked) directories for VBS execution".PadRight(90))|" -NoNewline
            [Console]::SetCursorPosition(0, $CursorTop + 8);
            Write-Host "|$("Checked $($Summary.MSI.Checked) directories for MSI execution".PadRight(90))|" -NoNewline
            [Console]::SetCursorPosition(0, $CursorTop + 9);
            Write-Host "|$("Found $($Summary.EXE.Allowing) directories allowing executable execution".PadRight(90))|" -NoNewline
            [Console]::SetCursorPosition(0, $CursorTop + 10);
            Write-Host "|$("Found $($Summary.EXE.NotAllowing) directories not allowing executable execution".PadRight(90))|" -NoNewline
            [Console]::SetCursorPosition(0, $CursorTop + 11);
            Write-Host "|$("Found $($Summary.PS1.Allowing) directories allowing PowerShell execution".PadRight(90))|" -NoNewline
            [Console]::SetCursorPosition(0, $CursorTop + 12);
            Write-Host "|$("Found $($Summary.PS1.NotAllowing) directories not allowing PowerShell execution".PadRight(90))|" -NoNewline
            [Console]::SetCursorPosition(0, $CursorTop + 13);
            Write-Host "|$("Found $($Summary.DLL.Allowing) directories allowing library execution".PadRight(90))|" -NoNewline
            [Console]::SetCursorPosition(0, $CursorTop + 14);
            Write-Host "|$("Found $($Summary.DLL.NotAllowing) directories not allowing library execution".PadRight(90))|" -NoNewline
            [Console]::SetCursorPosition(0, $CursorTop + 15);
            Write-Host "|$("Found $($Summary.BAT.Allowing) directories allowing batch execution".PadRight(90))|" -NoNewline
            [Console]::SetCursorPosition(0, $CursorTop + 16);
            Write-Host "|$("Found $($Summary.BAT.NotAllowing) directories not allowing batch execution".PadRight(90))|" -NoNewline
            [Console]::SetCursorPosition(0, $CursorTop + 17);
            Write-Host "|$("Found $($Summary.VBS.Allowing) directories allowing VBS execution".PadRight(90))|" -NoNewline
            [Console]::SetCursorPosition(0, $CursorTop + 18);
            Write-Host "|$("Found $($Summary.VBS.NotAllowing) directories not allowing VBS execution".PadRight(90))|" -NoNewline
            [Console]::SetCursorPosition(0, $CursorTop + 19);
            Write-Host "|$("Found $($Summary.MSI.Allowing) directories allowing MSI execution".PadRight(90))|" -NoNewline
            [Console]::SetCursorPosition(0, $CursorTop + 20);
            Write-Host "|$("Found $($Summary.MSI.NotAllowing) directories not allowing MSI execution".PadRight(90))|" -NoNewline
            [Console]::SetCursorPosition(0, $CursorTop + 21);
            Write-Host "+------------------------------------------------------------------------------------------+" -NoNewline   
        }
        catch {
        }
    }
}



function Base64StringCompressedToFile {
    param (
        [string]$FilePath,
        [string]$CompressedString
    )

    $bytes = [Convert]::FromBase64String($CompressedString)
    $ms = New-Object System.IO.MemoryStream
    $ms.Write($bytes, 0, $bytes.Length)
    [void]$ms.Seek(0, 0)
    $output = New-Object System.IO.MemoryStream
    $sw = New-Object System.IO.StreamReader(New-Object System.IO.Compression.DeflateStream($ms, [System.IO.Compression.CompressionMode]::Decompress))
    $sw.BaseStream.CopyTo($output)
    $bytesOut = $output.ToArray()
    Set-Content -Path $FilePath -Value $bytesOut -Encoding Byte
    $sw.Dispose()
    $output.Dispose()
    $ms.Dispose()
}

function StringToFile {
    param (  
        [string]$FilePath,
        [string]$DataString,
        [ValidateSet("ASCII", "UTF8")]$Encoding
    )
    $DataString | Out-File -FilePath $FilePath -Encoding $Encoding
}

function CreateTestFile {
    param (
        [string]$FilePath,
        [string]$Data
    )
    $extension = $FilePath[-4..-1] -join ''
    if ($extension -in @(".exe", ".dll", ".msi", ".bat", ".vbs", ".ps1")) {
        Base64StringCompressedToFile -FilePath $FilePath -CompressedString $Data  
    }
    else {
        StringToFile  -FilePath $FilePath -DataString $Data -Encoding (("ASCII" , "UTF8" )[!($extension -in (".bat", ".vbs"))])
    }
    
}

Function Get-ExecTime ($StartTime) {
    $execTime = (Get-Date) - $StartTime
    return '{0:000}:{1:00}:{2:00}:{3:00}.{4:000}' -f $execTime.Days, $execTime.Hours, $execTime.Minutes, $execTime.Seconds, $execTime.Milliseconds
}


function IsInternetFacing {
    param (
    )
    $isInternetFacing = $false
    try {
        $myOctet = (Get-NetIPAddress -AddressFamily IPv4 | Where-Object SuffixOrigin -ne 'WellKnown' | Where-Object AddressState -ne 'Tentative').IPAddress | ForEach-Object { ($_.split(".")[0]) }
        $isInternetFacing = @(Get-NetTCPConnection | Select-Object 'LocalAddress', "LocalPort", "RemoteAddress", "RemotePort", "State", "AppliedSetting" `
            | Where-Object LocalAddress -NE "0.0.0.0" `
            | Where-Object LocalAddress -NE "::" `
            | Where-Object LocalPort -LT 10000 `
            | Where-Object RemoteAddress -NE '0.0.0.0' `
            | Where-Object RemoteAddress -NotLike "192.168*" `
            | Where-Object RemoteAddress -NotLike "172*" `
            | Where-Object RemoteAddress -NotLike "10*" `
            | Where-Object RemoteAddress -NotLike "$myOctet*" `
            | Where-Object State -Match 'Established|LastAck' `
            | Where-Object RemoteAddress -NE '127.0.0.1' `
            | Where-Object localport -in ((get-nettcpconnection -State Listen | Select-Object LocalPort).localport | Sort-Object)).Count -gt 0
    }
    catch {
    }
    return $isInternetFacing 
}


###########################################################################################
###################################@note ML2 Tests#########################################
###########################################################################################
# Microsoft Office macros are blocked from making Win32 API calls.
function Test-ML2-ISM-1673 {
    [CmdletBinding()]
    param (
    )
    $Status = "Ineffective"
    $Findings = "" 
    $ShortFindings = "" #Justifaction
    $result = Get-AsrRuleJustification -Guid '92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b'
    $result | Out-String | Write-Verbose
    $ShortFindings = $result.Justification
    $Status = $result.Status
    if ($Status -eq "Unknown") {
        $Status = "Ineffective"
        $Findings = "One or more Attack Surface Reduction (ASR) rules required are not correctly implemented or enforced on the tested system. The affected control(s) do not align with the ASD’s recommended configuration for Microsoft Defender Exploit Guard ASR rules."
    }

    return [ordered]@{
        Status        = $Status
        Findings      = $Findings
        ShortFindings = $ShortFindings
    }
}

# Microsoft Office is blocked from creating child processes.
function Test-ML2-ISM-1667 {
    [CmdletBinding()]
    param (
    )
    $Status = "Ineffective"
    $Findings = "" 
    $ShortFindings = "" #Justifaction
    $result = Get-AsrRuleJustification -Guid 'd4f940ab-401b-4efc-aadc-ad5f3c50688a'
    $result | Out-String | Write-Verbose
    $ShortFindings = $result.Justification
    $Status = $result.Status
    if ($Status -eq "Unknown") {
        $Status = "Ineffective"
        $Findings = "One or more Attack Surface Reduction (ASR) rules required are not correctly implemented or enforced on the tested system. The affected control(s) do not align with the ASD’s recommended configuration for Microsoft Defender Exploit Guard ASR rules."
    }

    return [ordered]@{
        Status        = $Status
        Findings      = $Findings
        ShortFindings = $ShortFindings
    }
}

#Microsoft Office is blocked from creating executable content.
function Test-ML2-ISM-1668 {
    [CmdletBinding()]
    param (
    )
    $Status = "Ineffective"
    $Findings = "" 
    $ShortFindings = "" #Justifaction
    $result = Get-AsrRuleJustification -Guid '3b576869-a4ec-4529-8536-b80a7769e899'
    $result | Out-String | Write-Verbose
    $ShortFindings = $result.Justification
    $Status = $result.Status
    if ($Status -eq "Unknown") {
        $Status = "Ineffective"
        $Findings = "One or more Attack Surface Reduction (ASR) rules required are not correctly implemented or enforced on the tested system. The affected control(s) do not align with the ASD’s recommended configuration for Microsoft Defender Exploit Guard ASR rules."
    }

    return [ordered]@{
        Status        = $Status
        Findings      = $Findings
        ShortFindings = $ShortFindings
    }
}

#Microsoft Office is blocked from injecting code into other processes.
function Test-ML2-ISM-1669 {
    [CmdletBinding()]
    param (
    )
    $Status = "Ineffective"
    $Findings = "" 
    $ShortFindings = "" #Justifaction
    $result = Get-AsrRuleJustification -Guid '75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84'
    $result | Out-String | Write-Verbose
    $ShortFindings = $result.Justification
    $Status = $result.Status
    if ($Status -eq "Unknown") {
        $Status = "Ineffective"
        $Findings = "One or more Attack Surface Reduction (ASR) rules required are not correctly implemented or enforced on the tested system. The affected control(s) do not align with the ASD’s recommended configuration for Microsoft Defender Exploit Guard ASR rules."
    }

    return [ordered]@{
        Status        = $Status
        Findings      = $Findings
        ShortFindings = $ShortFindings
    }
}

# PDF software is blocked from creating child processes.
function Test-ML2-ISM-1670 {
    [CmdletBinding()]
    param (
    )
    $Status = "Ineffective"
    $Findings = "" 
    $ShortFindings = "" #Justifaction
    $result = Get-AsrRuleJustification -Guid '7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c'
    $result | Out-String | Write-Verbose
    $ShortFindings = $result.Justification
    $Status = $result.Status
    if ($Status -eq "Unknown") {
        $Status = "Ineffective"
        $Findings = "One or more Attack Surface Reduction (ASR) rules required are not correctly implemented or enforced on the tested system. The affected control(s) do not align with the ASD’s recommended configuration for Microsoft Defender Exploit Guard ASR rules."
    }

    return [ordered]@{
        Status        = $Status
        Findings      = $Findings
        ShortFindings = $ShortFindings
    }
}


# Microsoft Office is configured to prevent activation of Object Linking and Embedding packages.
function Test-ML2-ISM-1542 {
    [CmdletBinding()]
    param (
    )



    if (!(Test-IsOfficeInstalled)) { 
        $Status = "Not Applicable"
        $Findings = "Microsoft Office is not installed or not applicable to this device."
        $ShortFindings = "Not installed or Not applicable."

        return [ordered]@{
            Status        = $Status
            Findings      = $Findings
            ShortFindings = $ShortFindings
        }
    }

    $Status = "Ineffective"
    $Findings = "" 
    $ShortFindings = "Microsoft Office applications allow activation of OLE packages, enabling execution of embedded content and indicating the OLE activation policy is not correctly enforced." #Justifaction
    

    $registryKeys = @('HKCU:\Software\Policies\Microsoft\Office\16.0\Excel\Security',
        'HKCU:\Software\Policies\Microsoft\Office\16.0\PowerPoint\Security',
        'HKCU:\Software\Policies\Microsoft\Office\16.0\Word\Security',
        'HKCU:\Software\Microsoft\Office\16.0\Excel\Security', 
        'HKCU:\Software\Microsoft\Office\16.0\PowerPoint\Security',
        'HKCU:\Software\Microsoft\Office\16.0\Word\Security')

    $registryKeyExists = @($registryKeys | Where-Object { (Test-Path $_) -and ($_ -notcontains "Policies") })
    $registryKeyExistsP = @($registryKeys | Where-Object { (Test-Path $_) -and ($_ -contains "Policies") })

    $isValidSettingsP = $false
    if (($registryKeyExistsP | Measure-Object).Count -gt 0) {
        $isValidSettingsP = @($registryKeyExistsP | Foreach-Object {
                $(try {
    ((Get-ItemProperty $_ -Name PackagerPrompt -ErrorAction Stop).PackagerPrompt) -eq 2
                    }
                    catch {
                        $false
                    })
            }) -notcontains $false
    }

    $isValidSettings = $false
    if (($registryKeyExists | Measure-Object).Count -gt 0) {
        $isValidSettings = @($registryKeyExists | Foreach-Object {
                $(try {
    ((Get-ItemProperty $_ -Name PackagerPrompt -ErrorAction Stop).PackagerPrompt) -eq 2
                    }
                    catch {
                        $false
                    })
            }) -notcontains $false
    }


    $regKey = $registryKeys
    Set-Append-User-Application-Hardening-Source -ISM "ISM-1542" -RegPaths @($regKey) -Properties @("PackagerPrompt")


    
    if (@($isValidSettingsP, $isValidSettings) -contains $true) {
        $Status = "Effective"
        $ShortFindings = "Testing confirmed that Microsoft Office applications are configured to block activation of Object Linking and Embedding (OLE) packages."
    }


    return [ordered]@{
        Status        = $Status
        Findings      = $Findings
        ShortFindings = $ShortFindings
    }
}


# Allowed and blocked application control events are centrally logged.
function Test-ML2-ISM-1660 {
    [CmdletBinding()]
    param (
    )
    $Status = "Ineffective"
    $Findings = "" 
    $ShortFindings = "The Subscription Manager was not found in group policy." #Justifaction
    $gopForwarding = Get-GPOEventForwardingSettings

    if ($null -ne $gopForwarding -and ($gopForwarding | Measure-Object).Count) {
        $GPOName = $gopForwarding.GPOName
        $ValueData = $gopForwarding.ValueData
        $Status = "Effective"
        $ShortFindings = "The Subscription Manager was found in GPO $GPOName set to a value of $ValueData."
    }

    return [ordered]@{
        Status        = $Status
        Findings      = $Findings
        ShortFindings = $ShortFindings
    }
}

function Invoke-ProcessWithRedirect {
    param(
        [string]$File,
        [string]$ArgsForProcess,
        [int]$TimeoutSec
    )
    $LAUNCH_ERROR = [int]::MaxValue
    $TIMEOUT_ERROR = [int]::MinValue
    $stdOut = ""
    $stdErr = ""

    try {
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $File
        $psi.Arguments = $ArgsForProcess
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $psi.UseShellExecute = $false
        $psi.CreateNoWindow = $true

        $proc = New-Object System.Diagnostics.Process
        $proc.StartInfo = $psi
        $null = $proc.Start()

        # Drain buffers first
        $stdOut = $proc.StandardOutput.ReadToEnd().Trim()
        $stdErr = $proc.StandardError.ReadToEnd().Trim()

        if (-not $proc.WaitForExit($TimeoutSec * 1000)) {
            try { $proc.Kill() } catch {}
            return [pscustomobject]@{ ExitCode = $TIMEOUT_ERROR; StdOut = $stdOut; StdErr = $stdErr }
        }

        return [pscustomobject]@{
            ExitCode = $proc.ExitCode
            StdOut   = $stdOut
            StdErr   = $stdErr
        }
    }
    catch {
        return [pscustomobject]@{
            ExitCode = $LAUNCH_ERROR
            StdOut   = ""
            StdErr   = "Failed to launch ${File}: $($_.Exception.Message)"
        }
    }
}

function Test-AppControlBlocklist {
    [CmdletBinding()]
    param(
        [string[]] $Executables,
        [int] $TimeoutSeconds = 15,
        [switch] $AllPaths,
        [switch] $ExecuteAll,
        [switch] $ShowTable
    )

    $RecommendedSilentExecutables = @(
        'cscript.exe', 'wscript.exe', 'powershell.exe', 'pwsh.exe', 'dotnet.exe', 'msbuild.exe',
        'regsvr32.exe', 'regasm.exe', 'regsvcs.exe', 'odbcconf.exe', 'wmic.exe', 'wusa.exe',
        'certutil.exe', 'bitsadmin.exe', 'reg.exe', 'schtasks.exe', 'cmd.exe', 'netsh.exe', 'sc.exe',
        'tasklist.exe', 'taskkill.exe', 'icacls.exe', 'net.exe', 'wevtutil.exe', 'whoami.exe', 'takeown.exe',
        'bash.exe', 'wsl.exe'
    )
    if ($ExecuteAll -and (-not $Executables -or $Executables.Count -eq 0)) {
        $Executables = $RecommendedSilentExecutables
    }
    if (-not $Executables -or $Executables.Count -eq 0) {
        throw "No executables specified. Provide -Executables or use -ExecuteAll."
    }

    $SilentArgsMap = @{
        'dotnet.exe'     = @('')                 # no args to emit usage/version
        'pwsh.exe'       = @('--version', '-v')
        'powershell.exe' = @('-?')
        'cmd.exe'        = @('/c exit', '/?')
        'wscript.exe'    = @('//nologo /B')
        'cscript.exe'    = @('//nologo /B')
        'regsvr32.exe'   = @('/s')
        'regasm.exe'     = @('/?')
        'regsvcs.exe'    = @('/?')
        'odbcconf.exe'   = @('/S')
        'wmic.exe'       = @('/?')
        'wusa.exe'       = @('/quiet')
        'certutil.exe'   = @('-?', '/?')
        'bitsadmin.exe'  = @('/?')
        'reg.exe'        = @('/?')
        'schtasks.exe'   = @('/?')
        'netsh.exe'      = @('/?')
        'sc.exe'         = @('/?')
        'tasklist.exe'   = @('/?')
        'taskkill.exe'   = @('/?')
        'icacls.exe'     = @('/?')
        'net.exe'        = @('/?')
        'wevtutil.exe'   = @('/?')
        'whoami.exe'     = @('/?')
        'takeown.exe'    = @('/?')
        'msbuild.exe'    = @('/help', '/?')
        'bash.exe'       = @('-c exit')
        'wsl.exe'        = @('--version', '--help')
    }

    $commonPaths = @("$env:windir\System32", "$env:windir\SysWOW64",
        "$env:ProgramFiles", "$env:ProgramFiles(x86)") | Where-Object { $_ }

    $dotNetRoots = @("$env:WINDIR\Microsoft.NET\Framework", "$env:WINDIR\Microsoft.NET\Framework64") |
    Where-Object { Test-Path $_ }
    foreach ($root in $dotNetRoots) {
        Get-ChildItem -Path $root -Directory -ErrorAction SilentlyContinue |
        ForEach-Object { $commonPaths += $_.FullName }
    }

    $RedirectExecutables = @('dotnet.exe', 'powershell.exe', 'pwsh.exe', 'wmic.exe')
    $ShellExecutables = @('wusa.exe')

    $attemptRows = New-Object System.Collections.Generic.List[object]
    $ranNames = New-Object System.Collections.Generic.List[string]
    $blockedNames = New-Object System.Collections.Generic.List[string]
    $indeterminateNames = New-Object System.Collections.Generic.List[string]
    $notFoundNames = New-Object System.Collections.Generic.List[string]

    foreach ($exe in $Executables) {
        $exeName = [IO.Path]::GetFileName($exe).ToLower()

        $foundPaths = @()
        try {
            $cmds = Get-Command -Name $exeName -CommandType Application -ErrorAction SilentlyContinue
            if ($cmds) { $foundPaths += ($cmds | Select-Object -ExpandProperty Path) }
        }
        catch {}
        foreach ($p in $commonPaths) {
            $candidate = Join-Path -Path $p -ChildPath $exeName
            if (Test-Path -LiteralPath $candidate) { $foundPaths += $candidate }
        }
        $foundPaths = $foundPaths | Where-Object { $_ } | Select-Object -Unique

        # Filter out directories/invalids (e.g., 'C')
        $filteredFilePaths = @()
        foreach ($p in $foundPaths) {
            try {
                $attr = [System.IO.File]::GetAttributes($p)
                if (-not ($attr.HasFlag([System.IO.FileAttributes]::Directory))) {
                    $filteredFilePaths += $p
                }
            }
            catch {}
        }
        if ($filteredFilePaths.Count -gt 0) { $foundPaths = $filteredFilePaths }

        if (-not $foundPaths) {
            $attemptRows.Add([pscustomobject]@{
                    Name = $exeName; Path = $null; TestedArgs = $null; RunAttempted = $false; ExitCode = $null
                })
            $notFoundNames.Add($exeName) | Out-Null
            continue
        }
        if (-not $AllPaths) { $foundPaths = @($foundPaths[0]) }

        $exeRan = $false; $exeBlocked = $false; $exeIndet = $false

        foreach ($path in $foundPaths) {
            $argsToTry = if ($SilentArgsMap.ContainsKey($exeName)) { $SilentArgsMap[$exeName] } else { @('/?') }
            $usedArg = $null; $runTried = $false; $resultObj = $null

            foreach ($arg in $argsToTry) {
                $runTried = $true
                $usedArg = $arg

                if ($RedirectExecutables -contains $exeName) {
                    $resultObj = Invoke-ProcessWithRedirect -File $path -ArgsForProcess $arg -TimeoutSec $TimeoutSeconds
                }
                elseif ($ShellExecutables -contains $exeName) {
                    try {
                        $proc = Start-Process -FilePath $path -ArgumentList $arg -Wait -PassThru -WindowStyle Hidden
                        $resultObj = @{ ExitCode = $proc.ExitCode; StdOut = ""; StdErr = "" }
                    }
                    catch {
                        $resultObj = @{ ExitCode = [int]::MaxValue; StdOut = ""; StdErr = "Failed to launch" }
                    }
                }
                else {
                    try {
                        $pinfo = New-Object System.Diagnostics.ProcessStartInfo
                        $pinfo.FileName = $path
                        $pinfo.Arguments = $arg
                        $pinfo.CreateNoWindow = $true
                        $pinfo.WindowStyle = 'Hidden'
                        $pinfo.UseShellExecute = $false
                        $proc = [System.Diagnostics.Process]::Start($pinfo)

                        if (-not $proc.WaitForExit($TimeoutSeconds * 1000)) {
                            try { $proc.Kill() } catch {}
                            $resultObj = @{ ExitCode = [int]::MinValue; StdOut = ""; StdErr = "Timeout" }
                        }
                        else {
                            $resultObj = @{ ExitCode = $proc.ExitCode; StdOut = ""; StdErr = "" }
                        }
                    }
                    catch {
                        $resultObj = @{ ExitCode = [int]::MaxValue; StdOut = ""; StdErr = "Failed to launch" }
                    }
                }
                break
            }

            # Classification
            if ($null -eq $resultObj) {
                $exeIndet = $true
            }
            elseif ($resultObj.ExitCode -eq [int]::MaxValue) {
                $exeBlocked = $true            # launch blocked / failed
            }
            else {
                $exeRan = $true                # anything that launches counts as failed control
            }

            $attemptRows.Add([pscustomobject]@{
                    Name = $exeName; Path = $path; TestedArgs = $usedArg; RunAttempted = $runTried; ExitCode = $resultObj.ExitCode
                })
        }

        if ($exeRan) { $ranNames.Add($exeName) | Out-Null }
        elseif ($exeBlocked) { $blockedNames.Add($exeName) | Out-Null }
        elseif ($notFoundNames -contains $exeName) { }
        else { $indeterminateNames.Add($exeName) | Out-Null }
    }

    # Host-only table
    $displayRows = $attemptRows | ForEach-Object {
        $row = $_
        $res = if ($ranNames -contains $row.Name) { 'Fail' }
        elseif ($blockedNames -contains $row.Name -or $notFoundNames -contains $row.Name) { 'Pass' }
        else { 'Indeterminate' }
        [pscustomobject]@{
            Name = $row.Name; Path = $row.Path; TestedArgs = $row.TestedArgs;
            RunAttempted = $row.RunAttempted; ExitCode = $row.ExitCode; Result = $res
        }
    }

    $global:ISM1544ArtifactData = (Write-FileAndMoveCAD  -Content ( $displayRows  | ConvertTo-Csv -NoTypeInformation) -Type "BlockList" -FileType ".csv" -Description "Microsoft's recommended application blocklist" )
    if ($ShowTable) {
        $null = $displayRows | Sort-Object Name, Path |
        Format-Table Name, Path, TestedArgs, RunAttempted, ExitCode, Result -AutoSize |
        Out-Host
    }

    # Overall verdict
    $total = $Executables.Count
    $ran = $ranNames.Count
    $blocked = $blockedNames.Count
    $notfound = $notFoundNames.Count
    $indet = $indeterminateNames.Count

    if ($ran -gt 0) {
        $status = 'Ineffective'
        $just = "{0}/{1} executables executed successfully: {2}." -f $ran, $total, ($ranNames -join ', ')
        $rec = "Tighten the application control blocklist to explicitly deny execution of high-risk binaries and similar system utilities that can be leveraged for code execution or defense evasion. Review Microsoft’s recommended blocklist (ISM-1544) and verify these rules are enforced through the application control software."
    }
    elseif (($blocked + $notfound) -eq $total) {
        $status = 'Effective'
        $just = "All {0}/{1} executables were blocked or not found." -f ($blocked + $notfound), $total
        $rec = "Maintain Microsoft recommended blocklist."
    }
    else {
        $status = 'Partially Effective'
        $just = "Indeterminate results for {0}/{1} executables: {2}." -f $indet, $total, ($indeterminateNames -join ', ')
        $rec = "Manually verify indeterminate executables and review CodeIntegrity/AppLocker logs."
    }

    # Long, auditor-friendly finding (only when not fully effective)
    $longFindingsText = if ($status -ne 'Effective') {
        "Several Microsoft binaries remain executable despite blocklist policy. These utilities can be used to bypass security controls or run unsigned code."
    }
    else { $null }

    return [pscustomobject]@{
        Status         = $status
        Justification  = $just
        Recommendation = $rec
        LongFindings   = $longFindingsText
    }
}



function Test-ML2-ISM-1544 {
    [CmdletBinding()]
    param (
    )

    $result = Test-AppControlBlocklist -ExecuteAll -ShowTable
    $Status = $result.Status
    $Findings = $result.LongFindings
    $ShortFindings = $result.Justification #Justifaction

    return [ordered]@{
        Status        = $Status
        Findings      = $Findings
        ShortFindings = $ShortFindings
    }
}

# Patch Operating Systems
function Get-Windows-Version {
    $currentBuild = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name CurrentBuild).CurrentBuild
    $productName = (Get-CimInstance Win32_OperatingSystem).Caption
    $displayVersion = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name DisplayVersion).DisplayVersion

    return @{"Build" = $currentBuild; "ProductName" = $productName; "DisplayVersion" = $displayVersion }
}
# Check if OS is within support
function Test-OS-Is-Within-Support {
    [CmdletBinding()]
    param()

    $currentBuild = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name CurrentBuild).CurrentBuild
    $productName = (Get-CimInstance Win32_OperatingSystem).Caption
    $displayVersion = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name DisplayVersion).DisplayVersion
    $IsESU = $false
    try {
        $IsESU = (Get-WMIObject -Query 'SELECT Name FROM SoftwareLicensingProduct WHERE LicenseStatus = 1').Name -match "ESU"
    }
    catch {
    }
    Write-Verbose "Is ESU: $IsESU"
    Write-Verbose "Build: $currentBuild"
    Write-Verbose "productName: $productName"
    Write-Verbose "DisplayVersion: $displayVersion"
    
    
    
    $Status = "" 
    $Findings = ""
    $dateEndSupport = "N/A"

    $OSTableWindows10 = @(
        # Windows 10
        # check if ESU in LTSC
        # Enterprise LTSC,IoT Enterprise LTSC 
        @(10240, "1507", "End of servicing", "2025-10-14", ""),
        # Enterprise LTSC,IoT Enterprise LTSC 
        @(14393, "1607", "End of servicing", "2026-10-13", ""),
        # Enterprise LTSC,IoT Enterprise LTSC 
        @(17763, "1809", "End of servicing", "2029-01-09", ""),
        # Enterprise LTSC,IoT Enterprise LTSC 
        @(17763, "1809", "End of servicing", "2029-01-09", ""),
        # Enterprise LTSC,IoT Enterprise LTSC 
        #Mainstream  2027-01-12  
        @(19044, "21H2", "End of servicing", "2027-01-12", "Windows 10 Enterprise"),
        #Extended support 2032-01-13
        @(19044, "21H2", "End of servicing", "2032-01-13", "Windows 10 IoT Enterprise"),
        # Home,Pro,Pro Education,Pro for Workstations,Education,Enterprise,IoT Enterprise
        @(19045, "22H2", "2025-10-14", "", "")
    )


    $OSTableWindows11 = @(
        #Windows 11
        # Education,Enterprise,IoT Enterprise 2024-10-08
        # others 2023-10-10
        @(22000, "21H2", "2023-10-10", "2024-10-08", "Windows 11 Education|Windows 11 Enterprise|Windows 11 IoT Enterprise"),
        # Education,Enterprise,IoT Enterprise 2025-10-14
        # others 2024-10-08
        @(22621, "22H2", "2024-10-08", "2025-10-14", "Windows 11 Education|Windows 11 Enterprise|Windows 11 IoT Enterprise"),
        # Education,Enterprise,IoT Enterprise 2026-11-10
        # others 2025-11-11
        @(22631, "23H2", "2025-11-11", "2026-11-10", "Windows 11 Education|Windows 11 Enterprise|Windows 11 IoT Enterprise")
    )

    $OSTableWindows10 = $OSTableWindows10 | ForEach-Object {
        [PSCustomObject]@{
            Build                       = $_[0]
            Version                     = $_[1]
            EndOfSupport                = $_[2]
            EndOfSupportExtendedSupport = $_[3]
            MatchProductName            = $_[4]
        }
    }

    $OSTableWindows11 = $OSTableWindows11 | ForEach-Object {
        [PSCustomObject]@{
            Build            = $_[0]
            Version          = $_[1]
            EndOfSupport     = $_[2]
            EndOfSupport2    = $_[3] #use when MatchProductName
            MatchProductName = $_[4]
        }
    }


    $OSTableWindows10 = $OSTableWindows10 | Sort-Object { $_.Build }
    if ($PSBoundParameters.ContainsKey('Verbose') -and $PSBoundParameters.Verbose.IsPresent) {
        Write-Host ($OSTableWindows10 | Format-Table | Out-String) -ForegroundColor DarkYellow
    }  


    $OSTableWindows11 = $OSTableWindows11 | Sort-Object { $_.Build }
    if ($PSBoundParameters.ContainsKey('Verbose') -and $PSBoundParameters.Verbose.IsPresent) {
        Write-Host ($OSTableWindows11 | Format-Table | Out-String) -ForegroundColor DarkYellow
    }  
    
    
    switch ($productName) {
        { $_ -match "Windows 11" } {
            $typeOS = "Windows 11" 
            break
        }  
    
        { $_ -match "Windows 10" } {
            $typeOS = "Windows 10"
            break
        }
    
        { $_ -match "Windows 8" } {
            $typeOS = "Windows 8"
            break
        }
        { $_ -match "Windows 8.1" } {
            $typeOS = "Windows 8.1"
            break
        }
    
        { $_ -match "Windows 7" } {
            $typeOS = "Windows 7"
            break
        }
    
        { $_ -match "Windows Vista" } {
            $typeOS = "Windows Vista"
            break
        }
        Default {
            $typeOS = "Unknown"
        }
    }
    

    try {
        $today = (Get-Date)
        if ($typeOS -eq "Windows 11") {
            $matchedOS = $OSTableWindows11 | Where-Object { $_.Build -eq $currentBuild } | Select-Object -First 1
            if ($null -ne $matchedOS) {
                $dateEndSupport = $matchedOS.EndOfSupport
                if (![string]::IsNullOrEmpty($matchedOS.MatchProductName) -and $productName -match $matchedOS.MatchProductName) {
                    $dateEndSupport = $matchedOS.EndOfSupport2
                }
                Write-Verbose "Today: $($today.ToString("yyyy-MM-dd"))" 
                Write-Verbose "EndOfSupport: $dateEndSupport"  
                if ($today -lt [DateTime]$dateEndSupport) {
                    $Findings = "$productName is supported (OS Build: $currentBuild, $productName Version: $displayVersion)"
                    $Status = "Effective"
                }
                else {
                    $Findings = "$productName is not supported (OS Build: $currentBuild, $productName Version: $displayVersion)"
                    $Status = "Ineffective"
                }
                
            }
            else {
                $Findings = "The build number could not be detected, You would need to upgrade the Assesor. (OS Build: $currentBuild, $productName Version: $displayVersion)"
                $Status = "No Visibility"
                $dateEndSupport = "Unknown"
            }
        }
        elseif ($typeOS -eq "Windows 10") {
            if ($IsESU) {
                $matchedOS = $OSTableWindows10 | Where-Object { $_.Build -eq $currentBuild -and $productName -match $matchedOS.MatchProductName } | Select-Object -First 1
            }
            else {
                $matchedOS = $OSTableWindows10 | Where-Object { $_.Build -eq $currentBuild } | Select-Object -First 1
            }
    
            if ($null -ne $matchedOS) {
                $dateEndSupport = $matchedOS.EndOfSupport
                if ($IsESU) {
                    #$matchedOS.ProductName.contains("LTSC")
                    $dateEndSupport = $matchedOS.EndOfSupportExtendedSupport
                }
                Write-Verbose "Today: $($today.ToString("yyyy-MM-dd"))" 
                Write-Verbose "EndOfSupport: $dateEndSupport"  
                if ($today -lt [DateTime]$dateEndSupport) {
                    $Findings = "$productName is supported (OS Build: $currentBuild, $productName Version: $displayVersion)"
                    $Status = "Effective"
                }
                else {
                    $Findings = "$productName is not supported (OS Build: $currentBuild, $productName Version: $displayVersion)"
                    $Status = "Ineffective"
                }
            }
            else {
                $Findings = "The build number could not be detected, You would need to upgrade the Assesor. (OS Build: $currentBuild, $productName Version: $displayVersion)"
                $Status = "No Visibility"
                $dateEndSupport = "Unknown"
            }
        
        }
        else {
            $Findings = "$productName is an unsupported version (OS Build: $currentBuild, $productName Version: $displayVersion)"
            $Status = "Ineffective"
        }
    }
    catch {
        $Findings = "The build number could not be detected, You would need to upgrade the Assesor. (OS Build: $currentBuild, $productName Version: $displayVersion)"
        $Status = "No Visibility"
        $dateEndSupport = "Unknown"
    }

    
    return @{
        # Status          = $Status
        # Findings        = $Findings
        ESU             = $IsESU
        OSEndOfSupport  = $dateEndSupport
        OperatingSystem = Get-Windows-Version
    }
    
}


#Restrict Microsoft Office macros functions

function Test-Restrict-Microsoft-Office-Macros-MacroRuntimeScanScope-EICAR-Allowed {
    
    function local:Base64StringCompressedToFile {
        param (
            [string]$FilePath,
            [string]$CompressedString
        )
    
        $bytes = [Convert]::FromBase64String($CompressedString)
        $ms = New-Object System.IO.MemoryStream
        $ms.Write($bytes, 0, $bytes.Length)
        [void]$ms.Seek(0, 0)
        $output = New-Object System.IO.MemoryStream
        $sw = New-Object System.IO.StreamReader(New-Object System.IO.Compression.DeflateStream($ms, [System.IO.Compression.CompressionMode]::Decompress))
        $sw.BaseStream.CopyTo($output)
        $bytesOut = $output.ToArray()
        Set-Content -Path $FilePath -Value $bytesOut -Encoding Byte
        $sw.Dispose()
        $output.Dispose()
        $ms.Dispose()
    }
  
    
    $stringFileEXCELMACROEICAR = ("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" +
        "uHSgrcfrZaxzLzn9tvutPmWTDWU3erPjTh3EtzhvtY2kSlZR3ECEUjC/RUuskmW47KjY8wyhZBHzeipf/FSsq7rzol1ScfByVmnH" +
        "3jtO9in/TaLxowJupKxRNS0LIO4dmu99OXe9MgtxxlsZpcT2eYQwjsdo3aASaG5Kw2DxkOnNbwLRhYvh/PngAfSaMRAd2aYOETPT" +
        "yNYGnoZS5h+NUNzeX5BSi2eeoGgmrTt/EQ9d5C2UIrjbQt99SJdZypJirWwpgAqCGh8YiiY4NQpHKNzOZuzxg3++qhJfcVSDSv9J" +
        "tiCdJ9+FJtSbX+bBQntw1P9gkBY1g11EExPvRAT1FX0NXZtwfmn1F9iJZW3M77n5YrBRvYZ7WmGGWe/ECKxoipeL9upp29UxgyN5" +
        "MCPR5YXEQDeHjNcHWOIiVVr2lwQsprt1M2WoSq4vMSVtC/ToqnqddDMaWGp4iESoez3G4gwH3pwJ9ehM4nR7Dmg77NTO311c1hmo" +
        "3MdL4iKpq9IWArt1r7ynHpTz+uRhpnJksSzij05oOD1QtVGoamVTHtpovfTXq5qy3zvPEbAO03I+/bh73z5XCYpfI3al2Xhph4qY" +
        "ffRCbwVETQImFoxHp9pCRQxb80rrnUVSDn5aK96if5HHetPhV39uLiLk+SxTHFB9EbVlrbUeLCeIX2+tqLovzU/vzsKXbN4MO9nE" +
        "DalBkGklw/S9i1sk6j38eM8xeXtQjuP9tG8K5XW5+4mA0NXcccxg+aOc9TZXdkA1ak67N+V7PsHNYfcI6vUzXfNgzaAhtTzCknjD" +
        "gPm8GNoEszW9SgRwvn6vRgOaliIP5VXHScYNswrFE8FJW67m5NshSR22yQJpgso4M1Wda4F93XCJXju0XUQcBKtjHVL8fWhfxDxJ" +
        "mkj8rcdyy+r1IxxBh6KNgAWkL8j2nssH3LfJsG5byF+2QMk90Jf9MW/cpQSqGXDBMbSJWnCSyAsXou13C0EPi8A4VnAOy0+JcjJY" +
        "zYZxCzYEJ+ZDW1LM/WOl0kqt2zhIex6VOQldjaPyOhcfVeIRE4+NcPFJlC6lz3XWliXjpa7eBlzxTtWc99Ve5JkJlJFtNfyRc8Ss" +
        "8MdKdjIlTfbFJzHm70HZ6ktieR0vEF7htLaqm3wOCYz+sR9KuEt7Qw0gHokEUtaFg1tmG/sqXjKy2oFrB07gb6wlbKXLmAHRHhnD" +
        "OE5s7Ocyg7tOF72dNbybEIIi1Aupls53ldPnb5eSpIyxJ+Lrn9+CwI9s7UakLxYplgTbfPO0pdZSSotTuz7hGKMi9fcSNHh0xKod" +
        "pbuSZUven5pOq8yHNE0vnJDzJb4XzKYT/SRAusasXKkES+/TtBjYG5ARkhexQV9NI7xRQmxkjReDHzBk7wrJlXkQIXKOFrHUFszq" +
        "/8U3PrJtqRkE6ZpFhthQDbl4zP8d64ZVYwOo2VZYcCNcL3ALgROhlO+EUrcARbeqrc1vCc+JEihoG47wR76VoSN2m7Ue2YTSe9z3" +
        "IpImjo/98Lqz1POo9pmy/ksHSlbdGv7alfOu3Ekcu8UV5MGCJ8wzF2H1XyuO3FMpp/dMQenPPyMPt74olW4NR8EvOcD06hw20TW3" +
        "aI05SAqncRZEQZp+PtPeM77ICop/wvzdc0I+vvhxXiAAQBv4j+eEkEBGtoZyDrZ2jnSGtg7G/2XP/o/b5Tci43Ul++mRB7fAugVH" +
        "PTOckvLyzvmMZeGFyMJtCVrXAibx4s3YeDvN2xfCeSDdR7nJuj0vSPYNqtP3QDJTRFTJpyEl+ByJCjdVjsw7pejkd0DmAlhEBIPg" +
        "t3/m8/BStRats7e4DgXAIHkhia8q2lA1wPQqRHJv+RvwRMDjDEbZhwe5OWtaYfgaavYwCRyo8esFgAVz6VmIEnISguHFPWywcPPZ" +
        "wcKRz/Tufhu/bmbzU/yYhuhktKfEgGedcorkMobhCS3wvNw3s1pjtYzgEZnI2U1Z2DDktaB0bqaCL6UFK1kHghlaQDhTFFDcEf+h" +
        "qdvvpTYobUscetp/9FIppILnDQgQM0DnFOKlmB6cPPcIO8FI0y40yo43yEJjJrvucIny7bjsgwNztvr0NeCPKIe6Bi2VfDsVnNcF" +
        "/B3r9MWhEMN+U+oLCACA+GfW6dvZ/Yd0/0JmPL/tGj1s0CXICx7sBhbHhhysf4WBmOpdjT5QfJOpdLFhXh1xaEXc2VJM08/5FY+T" +
        "qD1Ptxch8Q1sTt272J+DcmH7+chgoFiWaA9Jbssb2j4oYPFQjdcMfCTRfjsiul4KGdhfjRz8wERBK4QkE1UU8q3zmFr0OGpmB9Yx" +
        "dlgvja0wTX+xrqbAA4+W13Uk2+FDssynHCOTFw8oy+LBVRbgPF3Zu0rBViw0J3bUBz8lv5TUcxhYlT751GwnZUaEHzfp6dYVFNAm" +
        "ZTZbWEaFsECcDrmBkmyBn+BO1DRE2WM0npgvBBalwjj5ulmr5j9ZI4JnStyRcn0NrQVfm49slBVT5x18i6QB5MVbpQYbcjxOWT4K" +
        "04mCoB0OEegB6//Ctj8cAfmwYCWd4xoY57geob+WYV/zt+V0nGLTSZN9IfPEaTfqiwtSvO8PMvUSa3ezhNRZcudRWls0Kn0Gkznl" +
        "gZvntmV8JTDaSK8JeVm47ab/9rF7139/4yHvQ/usbcpEsvVR9/HfgyYQMA3gf3uv5a/4m7dc/trBvxvu/4zS3znxJ/v9XwP/akL+" +
        "FybB/4cl+a/B/25y/DPKoP8R/L9YHv/az1+Nbv/CBez/bnv7ay9/dTz9C1QIf+t/+msHf12z/dPfQf3LCu5fQ/+6PvYvuGP8zWrZ" +
        "X8P/XTb/jDwaAOB/iOhfw/99/Psz0Oj/FP5fo6GcJBj4H23Qvz/ev79wkfGPo/8D")

    $PathEXCELFile = "$($env:TEMP)\TestMacro-EICAR.xlsm"
    $FileTestEICAR = "$env:TEMP\Test-EICAR.EICAR"
    try {
        [void][System.IO.File]::Delete($FileTestEICAR)
    }
    catch {
    }

    
    $job = Start-Job -ArgumentList ($PathEXCELFile, $FileTestEICAR, $stringFileEXCELMACROEICAR) -ScriptBlock {
        param($PathEXCELFile, $FileTestEICAR, $stringFileEXCELMACROEICAR)
        function Base64StringCompressedToFile {
            param (
                [string]$FilePath,
                [string]$CompressedString
            )
    
            $bytes = [Convert]::FromBase64String($CompressedString)
            $ms = New-Object System.IO.MemoryStream
            $ms.Write($bytes, 0, $bytes.Length)
            [void]$ms.Seek(0, 0)
            $output = New-Object System.IO.MemoryStream
            $sw = New-Object System.IO.StreamReader(New-Object System.IO.Compression.DeflateStream($ms, [System.IO.Compression.CompressionMode]::Decompress))
            $sw.BaseStream.CopyTo($output)
            $bytesOut = $output.ToArray()
            Set-Content -Path $FilePath -Value $bytesOut -Encoding Byte
            $sw.Dispose()
            $output.Dispose()
            $ms.Dispose()
        }

    
        Base64StringCompressedToFile -FilePath $PathEXCELFile -CompressedString $stringFileEXCELMACROEICAR
        Start-Sleep -Milliseconds 100
        $oApp = New-Object -ComObject Excel.Application
        $oApp.Visible = $false
        $oApp.Workbooks.Open($PathEXCELFile).Close()#Workbook_Open will be called
        [void]$oApp.Quit()
        Start-Sleep -Milliseconds 100
    }

    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    while (($job.State -ne "Completed") -and ($sw.Elapsed.TotalMilliseconds -lt 5000)) {
        Start-Sleep -Milliseconds 100
    }
    Stop-Job -Job $job
    Remove-Job -Job $job

    $AVAllowedEICAR = $(try { ([void][System.IO.File]::ReadAllText($FileTestEICAR) ); $true }catch { $false })

    try {
        [void][System.IO.File]::Delete($PathEXCELFile)
    }
    catch {
    }

    return $AVAllowedEICAR

}


function Get-Artifacts-Object {
    [CmdletBinding()]
    param (
        [object]$Content,
        [string]$Type,
        [string]$SubType,
        [string]$Browser,
        [int]$AdBlockedCount,
        [int]$AdNotBlockedCount,
        [int]$AdTotalCount,
        [string]$FileType,
        [string]$Description,
        [string]$ErrorDescription,
        [Switch]$Bytes
    )

    return [PSCustomObject]@{
        Type              = $Type
        SubType           = $SubType
        Browser           = $Browser
        AdBlockedCount    = $AdBlockedCount
        AdNotBlockedCount = $AdNotBlockedCount
        AdTotalCount      = $AdTotalCount
        FileNameHash      = $fileNameHash
        FileType          = $FileType
        Description       = $Description
        Error             = $ErrorDescription
    }
}

function Write-FileAndMoveCAD {
    [CmdletBinding()]
    param (
        [object]$Content,
        [string]$Type,
        [string]$SubType,
        [string]$Browser,
        [int]$AdBlockedCount,
        [int]$AdNotBlockedCount,
        [int]$AdTotalCount,
        [string]$FileType,
        [string]$Description,
        [string]$ErrorDescription,
        [Switch]$Bytes
    )
    try {
        # Create a temporary file
        $tempFile = [System.IO.Path]::GetTempFileName()
        if ($Bytes.IsPresent) {
            Set-Content -Path $tempFile -Value $Content -Encoding Byte
        }
        else {
            Set-Content -Path $tempFile -Value $Content
        }
        

        # Calculate SHA-1 hash of the file
        $sha1 = Get-FileHash -Path $tempFile -Algorithm SHA1
        $fileNameHash = "$($sha1.Hash).CAD"  # Change extension if needed
        Write-VerboseInfo -InputObject "Write-FileAndMoveCAD - $Description - SHA-1 hash: $($sha1.Hash)" -BackgroundColor Cyan -ForegroundColor Black

        # Define the destination path
        $destinationPath = Join-Path -Path $Global:CADSaveDirectory -ChildPath $fileNameHash

        # Move the file to the destination with the new name
        try {
            Move-Item -Path $tempFile -Destination $destinationPath -ErrorAction Stop -Force
        }
        catch {
            Write-VerboseInfo -InputObject "Write-FileAndMoveCAD - Failed to move file: '$tempFile' To '$destinationPath'" -BackgroundColor DarkRed -ForegroundColor Yellow
        }
        

        # Create a PSObject to return
        $fileInfo = [PSCustomObject]@{
            Type              = $Type
            SubType           = $SubType
            Browser           = $Browser
            AdBlockedCount    = $AdBlockedCount
            AdNotBlockedCount = $AdNotBlockedCount
            AdTotalCount      = $AdTotalCount
            FileNameHash      = $fileNameHash
            FileType          = $FileType
            Description       = $Description
            Error             = $ErrorDescription
        }

        return $fileInfo   
    }
    catch {
        $fileInfo = Get-Artifacts-Object -ErrorDescription "Error - Creating Artifacts File" -Type $Type -SubType $SubType -Browser $Browser -FileType $FileType -Description $Description
        return $fileInfo
    }

}



#general artifacts
function Get-CompletedUpdatesDataNative {
    [CmdletBinding()]
    param(
        [string]$DbPath
    )

    #region Script-Scoped Variables for Native Parser
    $script:Native_AllBytes = $null; $script:Native_PageSize = 0; $script:Native_TextEncoding = $null
    $script:Native_CompletedUpdatesRawColumns = @('PROVIDERID', 'UPDATEID', 'TIME_TEXT', 'TITLE', 'DESCRIPTION', 'MOREINFOURL', 'HISTORYCATEGORY', 'UNINSTALLTYPE_INT')
    $script:Native_AllFoundDataRows_FinalResult = New-Object System.Collections.Generic.List[psobject]
    #endregion

    #region Helper Functions
    function Convert-BytesTo-Int {
        param($bytes, $startIndex, $length)
        [int64]$value = 0; for ($i = 0; $i -lt $length; $i++) { $value = ($value -shl 8) + $bytes[$startIndex + $i] }; return $value
    }
    function Read-Varint {
        param([ref]$bytes, [ref]$offset)
        [int64]$value = 0; for ($i = 0; $i -lt 9; $i++) { $byte = $bytes.Value[$offset.Value++]; if ($i -eq 8) { $value = ($value -shl 8) + $byte; break }; $value = ($value -shl 7) + ($byte -band 0x7F); if (($byte -band 0x80) -eq 0) { break } }; return $value
    }

    function Parse-ActualTableDataFromLeafPage {
        param($pageBytes, [ref]$tempRowCollection)
        $pageHeaderOffset = 0; $cellCount = Convert-BytesTo-Int -bytes $pageBytes -startIndex ($pageHeaderOffset + 3) -length 2
        for ($i = 0; $i -lt $cellCount; $i++) {
            $cellPointerOffset = ($pageHeaderOffset + 8) + ($i * 2); $cellOffset = Convert-BytesTo-Int -bytes $pageBytes -startIndex $cellPointerOffset -length 2
            if ($cellOffset -eq 0 -or $cellOffset -ge $script:Native_PageSize) { continue }
            $currentOffset = $cellOffset; $offsetRef = [ref]$currentOffset; $bytesRef = [ref]$pageBytes
            Read-Varint -bytes $bytesRef -offset $offsetRef > $null; Read-Varint -bytes $bytesRef -offset $offsetRef > $null
            $headerStart = $currentOffset; $recordHeaderSize = Read-Varint -bytes $bytesRef -offset $offsetRef; $headerEnd = $headerStart + $recordHeaderSize
            $actualColumnSerialTypes = @(); while ($currentOffset -lt $headerEnd) { $actualColumnSerialTypes += (Read-Varint -bytes $bytesRef -offset $offsetRef) }
            $columnDataOffset = $currentOffset
            $rowProperties = @{ InstallDate = $null; TIME_TEXT_Raw = $null; TimeAsInt64 = $null; HotFixID = "N/A" }
            $script:Native_CompletedUpdatesRawColumns | ForEach-Object { if (-not $rowProperties.ContainsKey($_)) { $rowProperties[$_] = $null } }

            for ($c = 0; $c -lt $actualColumnSerialTypes.Count; $c++) {
                if ($c -ge $script:Native_CompletedUpdatesRawColumns.Count) { break }
                $serialType = $actualColumnSerialTypes[$c]; $columnName = $script:Native_CompletedUpdatesRawColumns[$c]
                if ($serialType -ge 13 -and ($serialType % 2 -eq 1)) {
                    # Text
                    $dataLength = ($serialType - 13) / 2
                    if (($columnDataOffset + $dataLength) -le $pageBytes.Length) {
                        $textValue = $script:Native_TextEncoding.GetString($pageBytes, $columnDataOffset, $dataLength)
                        $rowProperties[$columnName] = $textValue; $columnDataOffset += $dataLength
                        if ($columnName -eq 'TIME_TEXT') {
                            $rowProperties['TIME_TEXT_Raw'] = $textValue; $timeAsInt64Local = $null
                            if ([long]::TryParse($textValue, [ref]$timeAsInt64Local)) {
                                $rowProperties['TimeAsInt64'] = $timeAsInt64Local
                                try { $unixTimestampSeconds = $timeAsInt64Local / 1000; $epoch = Get-Date "1970-01-01T00:00:00Z"; $utcDate = $epoch.AddSeconds($unixTimestampSeconds); $rowProperties['InstallDate'] = $utcDate.ToLocalTime() } catch { $rowProperties['InstallDate'] = "Error:DateMath" }
                            }
                            else { $rowProperties['InstallDate'] = "Error:NotANumber" }
                        }
                        if ($columnName -eq 'TITLE' -and $textValue) { if ($textValue -match "(KB\d{7,})") { $rowProperties['HotFixID'] = $matches[1] } }
                    }
                    else { $rowProperties[$columnName] = "Err:TxtLen" }
                }
                elseif ($serialType -eq 1) {
                    # 1-byte Integer
                    $dataLength = 1
                    if (($columnDataOffset + $dataLength) -le $pageBytes.Length) { $rowProperties[$columnName] = Convert-BytesTo-Int -bytes $pageBytes -startIndex $columnDataOffset -length $dataLength; $columnDataOffset += $dataLength } else { $rowProperties[$columnName] = "Err:Int1Len" }
                }
                elseif ($serialType -eq 8) { $rowProperties[$columnName] = 0 }
                elseif ($serialType -eq 0) { $rowProperties[$columnName] = $null }
                else { $rowProperties[$columnName] = "Type:$serialType" }
            }
            $tempRowCollection.Value.Add([PSCustomObject]$rowProperties)
        }
    }

    function ParseDataPagesRecursively {
        param ($PageNum, [ref]$tempRowCollectionForAttempt)
        $pageOffset = ($PageNum - 1) * $script:Native_PageSize
        if (($pageOffset + $script:Native_PageSize - 1) -ge $script:Native_AllBytes.Length) { return }
        $currentPageBytes = $script:Native_AllBytes[$pageOffset..($pageOffset + $script:Native_PageSize - 1)]; $currentPageType = $currentPageBytes[0]
        if ($currentPageType -eq 0x0d) { Parse-ActualTableDataFromLeafPage -pageBytes $currentPageBytes -tempRowCollection $tempRowCollectionForAttempt }
        elseif ($currentPageType -eq 0x05) {
            $rightMostChildPageNum = Convert-BytesTo-Int -bytes $currentPageBytes -startIndex 8 -length 4; ParseDataPagesRecursively -PageNum $rightMostChildPageNum -tempRowCollection $tempRowCollectionForAttempt
            $cellCount = Convert-BytesTo-Int -bytes $currentPageBytes -startIndex 3 -length 2
            for ($i = 0; $i -lt $cellCount; $i++) {
                $cellPointerOffset = 12 + ($i * 2); $cellOffset = Convert-BytesTo-Int -bytes $currentPageBytes -startIndex $cellPointerOffset -length 2
                if ($cellOffset -eq 0) { continue }; $childPageNum = Convert-BytesTo-Int -bytes $currentPageBytes -startIndex $cellOffset -length 4
                ParseDataPagesRecursively -PageNum $childPageNum -tempRowCollection $tempRowCollectionForAttempt
            }
        }
    }
    #endregion

    $script:Native_AllBytes = [System.IO.File]::ReadAllBytes($DbPath)
    $headerBytes = $script:Native_AllBytes[0..99]; $pageSizeBytes = $headerBytes[16..17]; [System.Array]::Reverse($pageSizeBytes); $script:Native_PageSize = [System.BitConverter]::ToInt16($pageSizeBytes, 0)
    $encodingId = Convert-BytesTo-Int -bytes $headerBytes -startIndex 56 -length 4
    $script:Native_TextEncoding = switch ($encodingId) { 1 { [System.Text.Encoding]::UTF8 } 2 { [System.Text.Encoding]::Unicode } 3 { [System.Text.Encoding]::BigEndianUnicode } default { [System.Text.Encoding]::Default } }

    $foundCorrectRootPage = $null
    $script:Native_AllFoundDataRows_FinalResult = New-Object System.Collections.Generic.List[psobject] # Initialize for this run

    for ($pageToTry = 1; $pageToTry -le 100; $pageToTry++) {
        $tempAttemptRows = New-Object System.Collections.Generic.List[psobject]
        $tempAttemptRowsRef = [ref]$tempAttemptRows
        ParseDataPagesRecursively -PageNum $pageToTry -tempRowCollection $tempAttemptRowsRef

        if ($tempAttemptRows.Count -gt 0) {
            $firstRow = $tempAttemptRows[0]
            if (($firstRow.InstallDate -is [datetime]) -and
                ($firstRow.TITLE -is [string] -and ($firstRow.TITLE -like "*Update*" -or $firstRow.TITLE -like "*KB*" -or $firstRow.PROVIDERID))) {
                $script:Native_AllFoundDataRows_FinalResult.AddRange($tempAttemptRows)
                $foundCorrectRootPage = $pageToTry
                break
            }
        }
    }

    if ($foundCorrectRootPage) {
        return $script:Native_AllFoundDataRows_FinalResult
    }
    else {
        Write-Warning "Native Parser: Could not identify COMPLETEDUPDATES data in pages 1-100."
        return $script:Native_AllFoundDataRows_FinalResult
    }
}
#endregion

#region COM Fallback Function
function Get-UpdateHistoryCOM {
    [CmdletBinding()]
    param(
        [DateTime]$StartDate = (Get-Date).AddDays(-730),
        [DateTime]$EndDate = (Get-Date),
        [string]$ClientAppIDFilter = "*"
    )
    $updateHistoryCollection = @()
    try {
        $updateSession = New-Object -ComObject "Microsoft.Update.Session"
        $updateSearcher = $updateSession.CreateUpdateSearcher()
        $historyCount = $updateSearcher.GetTotalHistoryCount()
        if ($historyCount -eq 0) { return $updateHistoryCollection }
        $history = $updateSearcher.QueryHistory(0, $historyCount)
        $filteredHistory = $history | Where-Object {
            $clientMatch = $true; if ($ClientAppIDFilter -ne "*") { $clientMatch = $_.ClientApplicationID -eq $ClientAppIDFilter }
            $clientMatch -and ($_.Date -ge $StartDate) -and ($_.Date -le $EndDate)
        }

        foreach ($entry in $filteredHistory) {
            $hotfixID = "N/A";
            if ($entry.Title -match '(KB\d{7,})') { $hotfixID = $matches[0] }
            elseif ($entry.Description -match '(KB\d{7,})') { $hotfixID = $matches[0] }

            $resultString = switch ($entry.ResultCode) { 0 { "Not Started" }1 { "In Progress" }2 { "Succeeded" }3 { "Succeeded With Errors" }4 { "Failed" }5 { "Aborted" }default { "Unknown ($($entry.ResultCode))" } }

            $uninstallType = 0
            try {
                if (-not $entry.CanUninstall()) {
                    $uninstallType = 1
                }
            }
            catch {}

            $updateHistoryCollection += [PSCustomObject]@{
                InstallDate       = $entry.Date
                HotFixID          = $hotfixID
                TITLE             = $entry.Title
                PROVIDERID        = $entry.ClientApplicationID
                UPDATEID          = $entry.UpdateIdentity.UpdateID
                HISTORYCATEGORY   = "N/A (COM)"
                UNINSTALLTYPE_INT = $uninstallType
                DESCRIPTION       = $entry.Description
            }
        }
    }
    catch { 
        #Write-Error "COM Error: $($_.Exception.Message)" 
    }
    return $updateHistoryCollection
}
#endregion


function Get-GeneralArtifacts-UpdateHistory {
    [CmdletBinding()]
    param (
    )


    function GetDateFromHtmlContent {
        param (
            [string]$Content
        )
        $dateParsed = ""
        try {
            $data = [regex]::Matches($Content, '(?s)(?<=resultsbottomBorder resultspadding resultsIconWidth).*?(?=flatBlueButtonDownload focus-only)').Value[0]
            $data = [regex]::Matches($data, '(?s)(?<=</td><td).*?(?=</td><td)').Value
            $dateParsed = [regex]::Matches($data[3], '\d{1,2}/\d{1,2}/\d{4}').Value
        }
        catch {
    
        }
        return $dateParsed
    }



    $sourceDbPath = "C:\ProgramData\USOPrivate\UpdateStore\store.db"
    $combinedUpdateHistory = New-Object System.Collections.Generic.List[psobject]
    $nativeHistoryRetrieved = $false # Flag to track if native method successfully got data
    $comHistoryRetrieved = $false    # Flag to track if COM method successfully got data

    # Step 1: Try Native Parser
    if (Test-Path -Path $sourceDbPath) {
        $tempDbName = "store_copy_combined_merged_v2.db"
        $tempDb = Join-Path -Path $env:TEMP -ChildPath $tempDbName
        if (Test-Path $tempDb) { Remove-Item -Path $tempDb -Force -ErrorAction SilentlyContinue }
        try {
            Copy-Item -Path $sourceDbPath -Destination $tempDb -Force -ErrorAction Stop
            $nativeHistory = Get-CompletedUpdatesDataNative -DbPath $tempDb
            if ($null -ne $nativeHistory -and $nativeHistory.Count -gt 0) {
                # Write-Host "Native Parser: Successfully retrieved $($nativeHistory.Count) records." -ForegroundColor Green
                # **FIX**: Use a loop to add items to the generic list to avoid type casting errors.
                foreach ($item in $nativeHistory) {
                    $combinedUpdateHistory.Add($item)
                }
                $nativeHistoryRetrieved = $true
            }
            else {
                # Write-Warning "Native method returned no suitable data."
            }
        }
        catch {
            # Write-Warning "Error during Native method: $($_.Exception.Message)."
        }
        finally {
            if (Test-Path $tempDb) { Remove-Item -Path $tempDb -ErrorAction SilentlyContinue }
        }
    }
    else {
        # Write-Host "store.db not found. Native method will be skipped." -ForegroundColor Yellow
    }

    # Step 2: Always try COM Method to supplement or as primary if native failed
    $comHistory = $null
    try {
        $comHistory = Get-UpdateHistoryCOM
    }
    catch {

    }
    
    if ($null -ne $comHistory -and $comHistory.Count -gt 0) {
        # Write-Host "COM Method: Successfully retrieved $($comHistory.Count) records." -ForegroundColor Green
        $comHistoryRetrieved = $true

        # **FIX**: Use a loop to add items to the generic list to avoid type casting errors.
        foreach ($item in $comHistory) {
            $combinedUpdateHistory.Add($item)
        }
    }
    else {
        # Write-Warning "COM method returned no data."
    }
    $finalOutput = $null
    # --- Final Output Processing ---
    if ($combinedUpdateHistory.Count -gt 0) {
        $methodParts = @()
        if ($nativeHistoryRetrieved) { $methodParts += "Native Parser" }
        if ($comHistoryRetrieved) { $methodParts += "COM Object" }

        $methodUsedMessage = "Data sourced from: "
        if ($methodParts.Count -gt 0) {
            $methodUsedMessage += ($methodParts -join " & ")
        }
        else {
            $methodUsedMessage = "No data successfully sourced from any method."
        }

        # Write-Host "Total records in combined list before final filtering: $($combinedUpdateHistory.Count)"

        # Apply filters first, then perform deduplication before final output.
        $filteredHistory = $combinedUpdateHistory |
        Where-Object { $_.TITLE -notmatch "Defender|LegacyUOProvider|Security platform|Software Removal Tool" } |
        Where-Object { $_.UNINSTALLTYPE_INT -eq 0 } |
        Where-Object { $_.PROVIDERID -notmatch "ScanForUpdatesForUser|Driver|ScanForUpdates" } |
        Where-Object { ($_.PROVIDERID -ne "MoUpdateOrchestrator") -or ($_.HotFixID -ne "N/A") } |
        Where-Object { $_.HISTORYCATEGORY -notmatch "Other|Driver|Feature" }

        # Group by HotFixID (or Title if HotFixID is N/A) and select the newest one from each group.
        $finalOutput = $filteredHistory |
        Sort-Object -Property InstallDate -Descending |
        Group-Object -Property @{Expression = {
                if ($_.HotFixID -ne 'N/A') { $_.HotFixID } else { $_.TITLE }
            }
        } |
        ForEach-Object {
            # Output the first object in each group, which is the most recent.
            $_.Group[0]
        } |
        Sort-Object -Property InstallDate -Descending # Re-sort the final list by date.


        # Write-Host "Records after final filtering and deduplication: $($finalOutput.Count)" -ForegroundColor Cyan

        if ($finalOutput.Count -gt 0) {
            $finalOutput = $finalOutput | Select-Object @{Name = "InstallDate"; Expression = {
                    if ($_.InstallDate -is [datetime]) {
                        $_.InstallDate#.ToString("dd/MM/yyyy HH:mm:ss")
                    }
                    else { $_.InstallDate }
                }
            },
            HotFixID,
            TITLE,
            PROVIDERID,
            UPDATEID,
            HISTORYCATEGORY 
            $finalOutput = $finalOutput | Where-Object { $_.HotFixID -ne "N/A" }
            $finalOutput = $finalOutput | ForEach-Object {
                $obj = $_
                $stringSearch = $obj.HotFixID
                $releaseDate = $null
                $installDate = $obj.InstallDate
                if ($installDate -is [datetime]) {
                    try {
                        # $lastUpdatedDate = (Invoke-WebRequest "https://www.catalog.update.microsoft.com/Search.aspx?q=$([uri]::EscapeDataString($stringSearch))").ParsedHtml.body.getElementsByClassName("resultsbottomBorder resultspadding")[4].innerText
                        $lastUpdatedDate = GetDateFromHtmlContent  (Invoke-WebRequest "https://www.catalog.update.microsoft.com/Search.aspx?q=$([uri]::EscapeDataString($stringSearch))" -UseBasicParsing).Content

                        if (![string]::IsNullOrEmpty($lastUpdatedDate)) {
                            $dateParts = $lastUpdatedDate -split "/"
                            $releaseDate = (Get-Date -Year  $dateParts[2] -Month $dateParts[0]  -Day $dateParts[1]).Date
                        }  
                    }
                    catch {
                    }
                    $daysDiff = 0
                    try {
                        $daysDiff = (New-TimeSpan -Start $releaseDate -End $installDate).Days
                    }
                    catch {
                        $daysDiff = 0
                    }
                    if ( $releaseDate -is [datetime] -and $daysDiff -gt 0) {
                        [PSCustomObject]@{
                            InstallDate     = $obj.InstallDate
                            ReleaseDate     = $releaseDate
                            Days            = $daysDiff
                            Weeks           = [math]::Round(($daysDiff / 7), 2) 
                            HotFixID        = $obj.HotFixID
                            KB              = $obj.HotFixID
                            TITLE           = $obj.TITLE
                            PROVIDERID      = $obj.PROVIDERID
                            UPDATEID        = $obj.UPDATEID
                            HISTORYCATEGORY = $obj.HISTORYCATEGORY
                        }
                    }
                    else {
                        $obj | Add-Member -MemberType NoteProperty -Name "ReleaseDate" -Value "Unknown"
                    }
                }
            }
        }
        else {
            # Write-Host "No records remained after applying all filters." -ForegroundColor Yellow
        }
    }
    else {
        # Write-Warning "No update history found using any method after all attempts."
    }
    
    $updateSummary = $finalOutput
    $errorMessage = $null
    if ($null -eq $updateSummary) {
        $errorMessage = "Unable to get update history"
    }

    $Global:Last10UpdateHistoryChart = $updateSummary | Select-Object -First 10 | Select-Object KB, Weeks

    $updateSummary | Format-Table  -AutoSize | Out-String | Write-Verbose
    $tempFile = "$env:TEMP\$(New-Guid)-UpdateHistory.csv"
    $updateSummary  | Select-Object Title, ReleaseDate, InstallDate, Weeks, KB | Export-Csv -Path "$tempFile" -NoTypeInformation -Encoding UTF8
    if ([System.IO.File]::Exists($tempFile) -and [string]::IsNullOrEmpty($errorMessage)) {
        $result = Write-FileAndMoveCAD -Content ([IO.File]::ReadAllBytes($tempFile)) -Type "GeneralArtifact" -SubType "UpdateHistory" -FileType ".csv" -Description "Update History Report"  -Bytes 
    }
    if (![string]::IsNullOrEmpty($errorMessage)) {
        # $result = Write-FileAndMoveCAD -ErrorDescription $errorMessage -Type "GeneralArtifact" -SubType "UpdateHistory" -FileType ".csv" -Description "Update History Report"
        $result = Get-Artifacts-Object -ErrorDescription $errorMessage  -Type "GeneralArtifact" -SubType "UpdateHistory" -FileType ".csv" -Description "Update History Report"
    }
    try {
        [System.IO.File]::Delete($tempFile)
    }
    catch {
    }
    return $result
}


function Get-GeneralArtifacts-Computer-RSOP {
    [CmdletBinding()]
    param (
    )
    $result = $null
    if ($Global:ComputerRSOP) {
        $result = Write-FileAndMoveCAD -Content ($Global:ComputerRSOP) -Type "GeneralArtifact" -SubType "ComputerRSOP" -FileType ".html" -Bytes -Description "Computer RSOP Report"
    }
    else {
        # $result = [PSCustomObject]@{
        #     Error = "Not enough permissions to get Computer RSOP"
        # }
        $result = Get-Artifacts-Object -ErrorDescription "Error - Creating Artifacts File"  -Type "GeneralArtifact" -SubType "ComputerRSOP" -FileType ".html" -Description "Not enough permissions to get Computer RSOP"

    }
    return $result
}

function Get-GeneralArtifacts-Service-List {
    [CmdletBinding()]
    param (
    )
    $tempFile = "$env:TEMP\$(New-Guid)-Service.csv"
    Get-Service   | Export-Csv -Path  $tempFile  -NoTypeInformation -Encoding UTF8
    if ([System.IO.File]::Exists($tempFile)) {
        $result = Write-FileAndMoveCAD -Content ([IO.File]::ReadAllBytes($tempFile)) -Type "GeneralArtifact" -SubType "ServiceList" -FileType ".csv" -Bytes -Description "Get-Service Report"
    }
    try {
        [System.IO.File]::Delete($tempFile)
    }
    catch {
    }
    return $result
}

function Get-GeneralArtifacts-ASR {
    if ($global:GlobalBoundParameters.ContainsKey('ML2') -and ($null -ne $global:asrArtifacts)) {
        $result = Write-FileAndMoveCAD  -Content ($global:asrArtifacts  | ConvertTo-Csv -NoTypeInformation) -Type "GeneralArtifact" -SubType "ASR_Audit" -FileType ".csv" -Description "ASR Audit"
    }
    return $result
}

function Get-GeneralArtifacts-Process-List {
    [CmdletBinding()]
    param (
    )
    $tempFile = "$env:TEMP\$(New-Guid)-Process.csv"
    Get-Process  | Export-Csv -Path $tempFile -NoTypeInformation -Encoding UTF8
    if ([System.IO.File]::Exists($tempFile)) {
        $result = Write-FileAndMoveCAD -Content ([IO.File]::ReadAllBytes($tempFile)) -Type "GeneralArtifact" -SubType "ProcessList" -FileType ".csv" -Bytes -Description "Get-Process Report"
    }
    try {
        [System.IO.File]::Delete( $tempFile )
    }
    catch {
    }
    return $result
}


function Get-GeneralArtifacts-OutputImage-Verbose {
    [CmdletBinding()]
    param (
    )
    if ($Global:Verbose) {
        $tempFile = "$Global:ScriptPathRoot\$(Get-Date -Format "yyyyMMdd-HHmm")-OutputImage.html"
        Write-Host "Verbose output saved to: $tempFile" -ForegroundColor Green
        Get-ConsoleAsHtml | Out-file $tempFile
    }
}

function Get-GeneralArtifacts-OutputImage {
    [CmdletBinding()]
    param (
    )
    $tempFile = "$env:TEMP\$(New-Guid)-OutputImage.html"
    Get-ConsoleAsHtml | Out-file $tempFile
    if ([System.IO.File]::Exists($tempFile)) {
        $result = Write-FileAndMoveCAD -Content ([IO.File]::ReadAllBytes($tempFile)) -Type "GeneralArtifact" -SubType "ConsoleOutput" -FileType ".html" -Description "Console-Output" -Bytes 
    }
    try {
        [System.IO.File]::Delete( $tempFile )
    }
    catch {
    }
    return $result
}



# Microsoft Office macros in files originating from the internet are blocked. - blockcontentexecutionfrominternet
function Test-Restrict-Microsoft-Office-Macros-BlockContentFromTheInternet {
    [CmdletBinding()]
    param (
    )
    Write-VerboseInfo -Title "Test-M1-Restricted-Office-Macros - ISM-1488"
    $officeExecutablesInfo = @{
        "EXCEL.EXE"    = "Excel"
        "MSACCESS.EXE" = "Access"
        "POWERPNT.EXE" = "PowerPoint"
        "WINWORD.EXE"  = "Word"
        "VISIO.EXE"    = "Visio"
    }
    $OfficeInstalleds = Get-OfficeInstalled -OfficeExecutablesInfo $officeExecutablesInfo -Verbose:$(if ($PSBoundParameters.Verbose.IsPresent) { $true } else { $false })
    
    #validate registry key result
    $regValueName = "blockcontentexecutionfrominternet"
    $Properties = @($regValueName)
    $regPaths = @("HKCU:\Software\Microsoft\Office\{0}\{1}\Security", "HKCU:\Software\Microsoft\Office\{0}\{1}\Security\*\", "HKCU:\Software\Policies\Microsoft\Office\{0}\{1}\Security\", "HKCU:\Software\Policies\Microsoft\Office\{0}\{1}\Security\*\", "HKCU:\Software\Microsoft\Office\{0}\{1}\TrustCenter\", "HKCU:\Software\Policies\Microsoft\Office\{0}\{1}\TrustCenter\")
    foreach ($office in $OfficeInstalleds) {
        foreach ($appKey in $office.Apps.Keys) {
            if ($office.Apps.$appKey.Installed) {
                $regPaths | ForEach-Object {
                    $regCheck = (($_ -f "$($office.OfficeVersion).0", $officeExecutablesInfo["$appKey.EXE"]))
                    Set-Append-Restrict-Microsoft-Office-Source -ISM "ISM-1488" -RegPaths @($regCheck) -Properties $Properties
                    $resultCheck = (Get-ItemProperty -Path $regCheck -Name $regValueName -ErrorAction SilentlyContinue).$regValueName
                    if ($null -ne $resultCheck) { $office.Apps.$appKey.Result = $resultCheck }
                }
        
            }
        }
    }
    
    if ($Global:Verbose) {
        $source = $global:RestrictMicrosoftOfficeSource["ISM-1488"]
        if ($null -ne $source) {
            $source = @($source | Sort-Object @{Expression = { $_.Value -notcontains "Not Found" }; Ascending = $false })
            Write-VerboseInfo -InputObject ("`t{0}: {1}" -f "Source", "") -BackgroundColor DarkBlue
            Write-VerboseInfo -InputObject ("$(@($source | ForEach-Object {"`t`t$($_.Key)=$($_.Value)"}) | Out-String)")
        }
    }

    return $OfficeInstalleds
}

function OfficeInstalledsToPSCustomObject {
    param (
        [Object]$OfficeInstalleds
    )
    $OfficeInstalleds = foreach ($office in $OfficeInstalleds) {
        foreach ($appKey in $office.Apps.Keys) {
            [PSCustomObject]@{
                OfficeVersion            = $office.OfficeVersion
                OfficeVersionDisplayName = "Microsoft Office $((@{12 = "2007"; 14 = "2010"; 15 = "2013"; 16 = "2016+ (2019, 2022, MS365)" }).($office.OfficeVersion))" 
                App                      = $appKey
                AppDisplayName           = (Get-OfficeAppDisplayName "$appKey.EXE")
                Installed                = $office.Apps.$appKey.Installed
                Result                   = $office.Apps.$appKey.Result
                ResultString             = ""
                ResultPassed             = $null
                Details                  = $office.Apps.$appKey.Details
            }
        }
    }
    return $OfficeInstalleds
}



# Microsoft Office macro antivirus scanning is enabled. - macroruntimescanscope
function Test-Restrict-Microsoft-Office-Macros-MacroRuntimeScanScope {
    [CmdletBinding()]
    param (
    )

    Write-VerboseInfo -Title "Test-M1-Restricted-Office-Macros - ISM-1672"
    $officeExecutablesInfo = @{
        "EXCEL.EXE" = "Common"
    }
    $OfficeInstalleds = Get-OfficeInstalled -OfficeExecutablesInfo $officeExecutablesInfo  -Verbose:$(if ($PSBoundParameters.Verbose.IsPresent) { $true } else { $false })
    
    #validate registry key result
    $regValueName = "macroruntimescanscope"
    $Properties = @($regValueName)
    $regPaths = @("HKCU:\Software\Microsoft\Office\{0}\{1}\Security", "HKCU:\Software\Microsoft\Office\{0}\{1}\Security\*\", "HKCU:\Software\Policies\Microsoft\Office\{0}\{1}\Security\", "HKCU:\Software\Policies\Microsoft\Office\{0}\{1}\Security\*\", "HKCU:\Software\Microsoft\Office\{0}\{1}\TrustCenter\", "HKCU:\Software\Policies\Microsoft\Office\{0}\{1}\TrustCenter\")
    foreach ($office in $OfficeInstalleds) {
        foreach ($appKey in $office.Apps.Keys) {
            if ($office.Apps.$appKey.Installed) {
                $regPaths | ForEach-Object {
                    $regCheck = (($_ -f "$($office.OfficeVersion).0", $officeExecutablesInfo["$appKey.EXE"]))
                    Set-Append-Restrict-Microsoft-Office-Source -ISM "ISM-1672" -RegPaths @($regCheck) -Properties $Properties
                    $resultCheck = (Get-ItemProperty -Path $regCheck -Name $regValueName -ErrorAction SilentlyContinue).$regValueName
                    if ($null -ne $resultCheck) { $office.Apps.$appKey.Result = $resultCheck }
                }
            }
        }
    }

    if ($Global:Verbose) {
        $source = $global:RestrictMicrosoftOfficeSource["ISM-1672"]
        if ($null -ne $source) {
            $source = @($source | Sort-Object @{Expression = { $_.Value -notcontains "Not Found" }; Ascending = $false })
            Write-VerboseInfo -InputObject ("`t{0}: {1}" -f "Source", "") -BackgroundColor DarkBlue
            Write-VerboseInfo -InputObject ("$(@($source | ForEach-Object {"`t`t$($_.Key)=$($_.Value)"}) | Out-String)")
        }
    }

    return  $OfficeInstalleds
}

# Microsoft Office macros are disabled for users that do not have a demonstrated business requirement.
function Test-Restrict-Microsoft-Office-Macros-VBAWarnings {
    param (
    )
    Write-VerboseInfo -Title "Test-M1-Restricted-Office-Macros - ISM-1671"
    $officeExecutablesInfo = @{
        "EXCEL.EXE"    = "Excel"
        "MSACCESS.EXE" = "Access"
        "POWERPNT.EXE" = "PowerPoint"
        "WINWORD.EXE"  = "Word"
        "VISIO.EXE"    = "Visio"
        "MSPUB.EXE"    = "Publisher"
        "WINPROJ.EXE"  = "MS Project"
    }
    $OfficeInstalleds = Get-OfficeInstalled -OfficeExecutablesInfo $officeExecutablesInfo  -Verbose:$(if ($PSBoundParameters.Verbose.IsPresent) { $true } else { $false })
    
    #validate registry key result
    $regValueName = "vbawarnings"
    $Properties = @($regValueName)
    $regPaths = @("HKCU:\Software\Microsoft\Office\{0}\{1}\Security", "HKCU:\Software\Microsoft\Office\{0}\{1}\Security\*\", "HKCU:\Software\Policies\Microsoft\Office\{0}\{1}\Security\", "HKCU:\Software\Policies\Microsoft\Office\{0}\{1}\Security\*\", "HKCU:\Software\Microsoft\Office\{0}\{1}\TrustCenter\", "HKCU:\Software\Policies\Microsoft\Office\{0}\{1}\TrustCenter\")
    foreach ($office in $OfficeInstalleds) {
        foreach ($appKey in $office.Apps.Keys) {
            if ($office.Apps.$appKey.Installed) {
                $regPaths | ForEach-Object {
                    $regCheck = (($_ -f "$($office.OfficeVersion).0", $officeExecutablesInfo["$appKey.EXE"]))
                    Set-Append-Restrict-Microsoft-Office-Source -ISM "ISM-1671" -RegPaths @($regCheck) -Properties $Properties
                    $resultCheck = (Get-ItemProperty -Path $regCheck -Name $regValueName -ErrorAction SilentlyContinue).$regValueName
                    if ($null -ne $resultCheck) { $office.Apps.$appKey.Result = $resultCheck }
                }
            }
        }
    }
    
    if ($Global:Verbose) {
        $source = $global:RestrictMicrosoftOfficeSource["ISM-1671"]
        if ($null -ne $source) {
            $source = @($source | Sort-Object @{Expression = { $_.Value -notcontains "Not Found" }; Ascending = $false })
            Write-VerboseInfo -InputObject ("`t{0}: {1}" -f "Source", "") -BackgroundColor DarkBlue
            Write-VerboseInfo -InputObject ("$(@($source | ForEach-Object {"`t`t$($_.Key)=$($_.Value)"}) | Out-String)")
        }
    }
    return  $OfficeInstalleds

}

# Microsoft Office macro security settings cannot be changed by users.
function Test-Restrict-Microsoft-Office-Macros-MacroSecuritySettings {
    param (
    )
    Write-VerboseInfo -Title "Test-M1-Restricted-Office-Macros - ISM-1489 - Run Same as ISM-1671"
    return (Test-Restrict-Microsoft-Office-Macros-VBAWarnings)

}

#[x] this is a POC test Review to check if is useful
function GetDetailsStringFromTestResult {
    param (
        [Parameter(Mandatory = $true)]
        [object]$App,
        [Parameter(Mandatory = $true)]
        [string]$CheckType,
        [Parameter(Mandatory = $false)]
        [string]$Language
    )
    
    if (!$PSBoundParameters.ContainsKey('Language') -or [string]::IsNullOrEmpty($Language)) {
        $Language = (Get-WinSystemLocale).Name
    }
    
    $MLStrings = @{
        "en-US" = 
        @{"Installed" = "INSTALLED"; "NotInstalled" = "NOT INSTALLED" 
            "ValidConfiguration" = "VALID CONFIGURATION:"; "InvalidConfiguration" = "INVALID CONFIGURATION:"
            "SUCCESS" = "SUCCESS"; "FAILURE" = "FAILURE"
            #VBA Warnings registry value meanings
            "VBAWarnings" = @{
                0 = "VBA Warnings registry value was not configured.";
                1 = "VBA Warnings registry value not set to the recommended setting, Office macros will execute without prompting the user."; 
                2 = "VBA Warnings registry value is set to disable all with notification (Prompt User control)."; 
                3 = "VBA Warnings registry value is set to disable all except digitally signed macros (only allow signed macros control)."; 
                4 = "VBA Warnings registry value is set to disable all macros without user notification."
            }
            #BlockContentFromTheInternet registry value meanings
            "BlockContentFromTheInternet" = @{
                0 = "BlockContentFromTheInternet is not set to block content execution from the internet, or is not configured.";
                1 = "BlockContentFromTheInternet registry value is set to block content execution from the internet. This is the recommended setting."; 
            }

            #MacroRuntimeScanScope registry value meanings
            "MacroRuntimeScanScope" = @{
                0 = "Macro Runtime Scanning disabled for all documents.";
                1 = "Macro Runtime Scanning registry value is set to enabled for low trust documents."; 
                2 = "Macro Runtime Scanning registry value is set to enabled for all documents."; 
            }
            #MacroSecuritySettings registry value meanings 
            "MacroSecuritySettings" = @{
                -1 = "VBA Macro Notification is not configured.";
                0  = "VBA Macro Notification Settings can't be changed but is disabled.";
                1  = "VBA Macro Notification Settings is enabled.";
            }
        }
    }

    if (!$MLStrings.ContainsKey($Language)) {
        $Language = "en-US"
    }

    if ($App.Installed) {
        $App.Details = "$($App.OfficeVersionDisplayName) $($App.AppDisplayName) ($($MLStrings[$Language]["Installed"]))"
    }
    else {
        $App.Details = "$($App.OfficeVersionDisplayName) $($App.AppDisplayName) ($($MLStrings[$Language]["NotInstalled"]))"
    }

    switch ($CheckType) {
        "VBAWarnings" {
            $validResult = (3, 4)
            if ($App.Result -in $validResult) {
                $App.Details = $($MLStrings[$Language]["ValidConfiguration"]) + " " + $App.Details + " " + $($MLStrings[$Language]["VBAWarnings"][$App.Result])
                $App.ResultString = $($MLStrings[$Language]["SUCCESS"])
                $App.ResultPassed = $true
            }
            else {
                $App.Details = $($MLStrings[$Language]["InvalidConfiguration"]) + " " + $App.Details + " " + $($MLStrings[$Language]["VBAWarnings"][0])
                $App.ResultString = $($MLStrings[$Language]["FAILURE"])
                $App.ResultPassed = $false
            }
        }
        "BlockContentFromTheInternet" {
            $validResult = (1)

            if ($App.Result -in $validResult) {
                $App.Details = $($MLStrings[$Language]["ValidConfiguration"]) + " " + $App.Details + " " + $($MLStrings[$Language]["BlockContentFromTheInternet"][$App.Result])
                $App.ResultString = $($MLStrings[$Language]["SUCCESS"])
                $App.ResultPassed = $true
            }
            else {
                $App.Details = $($MLStrings[$Language]["InvalidConfiguration"]) + " " + $App.Details + " " + $($MLStrings[$Language]["BlockContentFromTheInternet"][0])
                $App.ResultString = $($MLStrings[$Language]["FAILURE"])
                $App.ResultPassed = $false
            }
        
        }

        "MacroRuntimeScanScope" {
            $validResult = (1, 2)

            if ($App.Result -in $validResult) {
                $App.Details = $($MLStrings[$Language]["ValidConfiguration"]) + " " + $App.Details + " " + $($MLStrings[$Language]["MacroRuntimeScanScope"][$App.Result])
                $App.ResultString = $($MLStrings[$Language]["SUCCESS"])
                $App.ResultPassed = $true
            } 
            else {  
                $App.Details = $($MLStrings[$Language]["InvalidConfiguration"]) + " " + $App.Details + " " + $($MLStrings[$Language]["MacroRuntimeScanScope"][0])
                $App.ResultString = $($MLStrings[$Language]["FAILURE"])
                $App.ResultPassed = $false
            }

        }
        "MacroSecuritySettings" {
            # $validResult = (1)
            $validResult = (3, 4)

            if ($App.Result -in $validResult) {
                $App.Details = $($MLStrings[$Language]["ValidConfiguration"]) + " " + $App.Details + " " + $($MLStrings[$Language]["MacroSecuritySettings"][$App.Result])
                $App.ResultString = $($MLStrings[$Language]["SUCCESS"])
                $App.ResultPassed = $true
            }
            else {
                $App.Details = $($MLStrings[$Language]["InvalidConfiguration"]) + " " + $App.Details + " " + $($MLStrings[$Language]["MacroSecuritySettings"][-1])
                $App.ResultString = $($MLStrings[$Language]["FAILURE"])
                $App.ResultPassed = $false
            }

        }

        Default {}
    }
}


#Aplication Control functions
#Application control is implemented on workstations.
#ISM-0843
function Get-ML1-AC-01 {
    [CmdletBinding()]
    param (  
    )
    
    Write-VerboseInfo -Title "Test-M1-Application-Control - ISM-0843"

    #default
    $Status = "Ineffective"
    $Findings = "There is no Application Control tool deployed in the organisation. An Application Control tool that utilises path exceptions, publisher rules and script control to prevent unauthorised execution would meet the control."
    $ShortFindings = "There is no Application Control implemented in the organisation."

    $foundApplicationControls = @{}

    
    #Microsoft AppLocker
    If ((Get-Service -Name AppIDSvc -ErrorAction SilentlyContinue).Status -eq 'Running' ) {
        Write-VerboseInfo -InputObject "[Microsoft AppLocker] is running" -ForegroundColor DarkRed -BackgroundColor Gray
        $foundApplicationControls["Microsoft AppLocker"] = @{IsEffective = $true; Details = "" }
    }
    else {
        Write-VerboseInfo -InputObject "[Microsoft AppLocker] is running" -ForegroundColor DarkGreen -BackgroundColor Gray
    }
    

    #Microsoft WDAC
    try {
        $deviceGuard = (Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard -Verbose:$false)
        $CodeIntegrityPolicyEnforcementStatus = $deviceGuard.CodeIntegrityPolicyEnforcementStatus
        $UsermodeCodeIntegrityPolicyEnforcementStatus = $deviceGuard.UsermodeCodeIntegrityPolicyEnforcementStatus
        if ($CodeIntegrityPolicyEnforcementStatus -eq 2) {
            $foundApplicationControls["Microsoft WDAC"] = @{IsEffective = $true; Details = "" }
            Write-VerboseInfo -InputObject "[DeviceGuard] OK" -ForegroundColor DarkGreen -BackgroundColor Gray
            # $foundApplicationControls["Microsoft WDAC"].Details = @("Not Configured", "Audit Mode", "Enforce Mode")[$UsermodeCodeIntegrityPolicyEnforcementStatus]
            if ($UsermodeCodeIntegrityPolicyEnforcementStatus -ne 2) {
                $foundApplicationControls["Microsoft WDAC"].IsEffective = $false
                $foundApplicationControls["Microsoft WDAC"].Details = " but was not correctly configured to enforce policy."
                Write-VerboseInfo -InputObject "[DeviceGuard] OK - but was not correctly configured to enforce policy." -ForegroundColor DarkRed -BackgroundColor Gray
            }
        }

    }
    catch {
        Write-VerboseInfo -InputObject "[DeviceGuard] is Missing" -ForegroundColor DarkRed -BackgroundColor Gray
    }


    #VMWare Carbon Black
    If ((Get-Service -Name parity -ErrorAction SilentlyContinue).Status -eq 'Running') {
        $foundApplicationControls["VMWare Carbon Black"] = @{IsEffective = $true; Details = "" }
        Write-VerboseInfo -InputObject "[VMWare Carbon Black] is running" -ForegroundColor DarkGreen -BackgroundColor Gray
    }
    else {
        Write-VerboseInfo -InputObject "[VMWare Carbon Black] is not running" -ForegroundColor DarkRed -BackgroundColor Gray
    }

    #Ivanti Application Control
    If ((Get-Service -Name 'appsense application manager agent' -ErrorAction SilentlyContinue).Status -eq 'Running') {
        $foundApplicationControls["Ivanti Application Control"] = @{IsEffective = $true; Details = "" }
        Write-VerboseInfo -InputObject "[Ivanti Application Control] is running" -ForegroundColor DarkGreen -BackgroundColor Gray
    }
    else {
        Write-VerboseInfo -InputObject "[Ivanti Application Control] is not running" -ForegroundColor DarkRed -BackgroundColor Gray
    }

    #ThreatLocker
    If ($(Get-Service -Name threatlockerservice -ErrorAction SilentlyContinue).Status -eq 'Running') {
        $foundApplicationControls["ThreatLocker"] = @{IsEffective = $true; Details = "" }
        Write-VerboseInfo -InputObject "[ThreatLocker] is running" -ForegroundColor DarkGreen -BackgroundColor Gray
    }
    else {
        Write-VerboseInfo -InputObject "[ThreatLocker] is not running" -ForegroundColor DarkRed -BackgroundColor Gray
    }

    #AirLock Digital
    If ($(Get-Service -Name AirlockClient -ErrorAction SilentlyContinue).Status -eq 'Running') {
        $foundApplicationControls["AirLock Digital"] = @{IsEffective = $true; Details = "" }
        Write-VerboseInfo -InputObject "[AirLock Digital] is running" -ForegroundColor DarkGreen -BackgroundColor Gray
    }
    else {
        Write-VerboseInfo -InputObject "[AirLock Digital] is not running" -ForegroundColor DarkRed -BackgroundColor Gray
    }

    #BeyondTrust Privilege Management Cloud Adapter
    If ($(Get-Service -Name IC3Adapter -ErrorAction SilentlyContinue).Status -eq 'Running') {
        $foundApplicationControls["Beyond Trust"] = @{IsEffective = $true; Details = "" }
        Write-VerboseInfo -InputObject "[Beyond Trust] is running" -ForegroundColor DarkGreen -BackgroundColor Gray
    }
    else {
        Write-VerboseInfo -InputObject "[Beyond Trust] is not running" -ForegroundColor DarkRed -BackgroundColor Gray
    }


    #set status 
    $effectiveCount = 0
    foreach ($key in $foundApplicationControls.Keys) {
        if ($foundApplicationControls[$key].IsEffective -eq $true) { $effectiveCount++ }
    }

    if ($effectiveCount -gt 0) {
        $Status = "Effective"
    } 

    
    $applicationControls = @($foundApplicationControls.Keys)
    #set findings
    if ($foundApplicationControls.Count -gt 1) {
        $applicationControls = ($applicationControls -join ", ").Replace(", $($applicationControls[-1])", " and $($applicationControls[-1])")
        $applicationControlsFindings = "$applicationControls were found to be on workstation $($env:COMPUTERNAME)."
        $Findings = $applicationControlsFindings.Trim()
        
        $detailsFindings = ""
        #check details extra findings
        foreach ($key in $foundApplicationControls.Keys) {
            if ($foundApplicationControls[$key].Details -ne "") {
                $detailsFindings += " $($key): $($foundApplicationControls[$key].Details)."
            }
        }
        $Findings += $detailsFindings
        $ShortFindings = "Application control was found to be on workstation."

        #set status
        $effectiveCount = ($foundApplicationControls.GetEnumerator() |  ForEach-Object { $_.Value.IsEffective }).Count
        if ($effectiveCount -gt 0) { $Status = "Effective" } 
    }
    else {
        if ($foundApplicationControls.Count -eq 1) {
            $applicationControlsFindings = "$applicationControls was found to be in workstation $($env:COMPUTERNAME)"
            $Findings = $applicationControlsFindings.Trim()
            $ShortFindings = "Application control was found to be on workstation but was not correctly configured."
            
            #set details
            foreach ($key in $foundApplicationControls.Keys) {
                if ($foundApplicationControls[$key].Details -ne "") {
                    # $detailsFindings += " However is set to $($foundApplicationControls[$key].Details)."
                    $detailsFindings += "$($foundApplicationControls[$key].Details)"
                }
                else {
                    $detailsFindings += "."
                }
            }
            $Findings += $detailsFindings
        }
    }
    
    return [ordered]@{
        Status        = $Status
        Findings      = $Findings
        ShortFindings = $ShortFindings
    }
}

#Application control is applied to user profiles and temporary folders used by operating systems, web browsers and email clients.
#ISM-1870
function Get-ML1-AC-02 {
    [CmdletBinding()]
    param (
        [object]$Results
    )

    Write-VerboseInfo -Title "Test-M1-Application-Control - ISM-1870"
    
    $defaultISM = [ordered]@{
        Status        = "Ineffective"
        Findings      = "The test cannot be executed as no directories were found."
        ShortFindings = "No directories found."
    }
    if ($null -eq $Results) {
        return  $defaultISM
    }
    if (!$Results.Contains("ResultEXE")) {
        [void]$Results.Add("ResultEXE", @{}) 
    }
    if (!$Results.Contains("ResultPS1")) {
        [void]$Results.Add("ResultPS1", @{}) 
    }
    if (!$Results.Contains("ResultVBS")) {
        [void]$Results.Add("ResultVBS", @{}) 
    }
    if (!$Results.Contains("ResultBAT")) {
        [void]$Results.Add("ResultBAT", @{}) 
    }
    if (!$Results.Contains("ResultDLL")) {
        [void]$Results.Add("ResultDLL", @{}) 
    }
    if (!$Results.Contains("ResultMSI")) {
        [void]$Results.Add("ResultMSI", @{}) 
    }

    $ResultEXE = $Results.ResultEXE
    $ResultPS1 = $Results.ResultPS1
    $ResultVBS = $Results.ResultVBS
    $ResultBAT = $Results.ResultBAT
    $ResultDLL = $Results.ResultDLL
    $ResultMSI = $Results.ResultMSI


    $chromeTempPath = "$Env:USERPROFILE\AppData\Local\Google\Chrome\User Data\Default\Cache"
    $edgeTempPath = "$Env:USERPROFILE\AppData\Local\Microsoft\Edge\User Data\Default\Cache"
    $firefoxTempPath = "" #[ ]REVIEW "$env:LOCALAPPDATA\Temp"
    $braveTempPath = "$Env:USERPROFILE\AppData\Local\BraveSoftware\Brave-Browser\User Data\Default\Cache"

    #get all temp paths
    $chromeTempPaths = @($chromeTempPath; Get-ChildItem $chromeTempPath -Recurse -Directory -ErrorAction SilentlyContinue | ForEach-Object { $_.fullname } )
    $edgeTempPaths = @($edgeTempPath; Get-ChildItem $edgeTempPath -Recurse -Directory -ErrorAction SilentlyContinue | ForEach-Object { $_.fullname } )
    $firefoxTempPaths = @($firefoxTempPath; Get-ChildItem $firefoxTempPath -Recurse -Directory -ErrorAction SilentlyContinue | ForEach-Object { $_.fullname } )
    $braveTempPaths = @($braveTempPath; Get-ChildItem $braveTempPath -Recurse -Directory -ErrorAction SilentlyContinue | ForEach-Object { $_.fullname } )
    $allPaths = @($chromeTempPaths; $edgeTempPaths; $firefoxTempPaths; $braveTempPaths)

    Write-VerboseInfo -InputObject "chromeTempPaths $(($chromeTempPaths | Measure-Object).Count)"
    Write-VerboseInfo -InputObject "edgeTempPaths: $(($edgeTempPaths | Measure-Object).Count)"
    Write-VerboseInfo -InputObject "firefoxTempPaths: $(($firefoxTempPaths | Measure-Object).Count)"
    Write-VerboseInfo -InputObject "braveTempPaths: $(($braveTempPaths | Measure-Object).Count)"


    $broswersAllowExecution = @{}
    #check chrome temp exection
    foreach ($path in $chromeTempPaths) {
        if ($ResultEXE.Contains($path)) {
            #[ordered] use Contains instead of ContainsKey
            if ($ResultEXE[$path].ExitCode -or $ResultPS1[$path].ExitCode -or $ResultVBS[$path].ExitCode -or $ResultBAT[$path].ExitCode -or $ResultDLL[$path].ExitCode -or $ResultMSI[$path].ExitCode) {
                $broswersAllowExecution.Chrome = $broswersAllowExecution.Chrome + 1
            }
        }
    }

    #check edge temp exection
    foreach ($path in $edgeTempPaths) {
        if ($ResultEXE.Contains($path)) {
            if ($ResultEXE[$path].ExitCode -or $ResultPS1[$path].ExitCode -or $ResultVBS[$path].ExitCode -or $ResultBAT[$path].ExitCode -or $ResultDLL[$path].ExitCode -or $ResultMSI[$path].ExitCode) {
                $broswersAllowExecution.Edge = $broswersAllowExecution.Edge + 1
            }
        }
    }

    #check brave temp exection
    foreach ($path in $braveTempPaths) {
        if ($ResultEXE.Contains($path)) {
            if ($ResultEXE[$path].ExitCode -or $ResultPS1[$path].ExitCode -or $ResultVBS[$path].ExitCode -or $ResultBAT[$path].ExitCode -or $ResultDLL[$path].ExitCode -or $ResultMSI[$path].ExitCode) {
                $broswersAllowExecution.Brave = $broswersAllowExecution.Brave + 1
            }
        }
    }

    #check firefox temp exection
    foreach ($path in $firefoxTempPaths) {
        if ($ResultEXE.Contains($path)) {
            if ($ResultEXE[$path].ExitCode -or $ResultPS1[$path].ExitCode -or $ResultVBS[$path].ExitCode -or $ResultBAT[$path].ExitCode -or $ResultDLL[$path].ExitCode -or $ResultMSI[$path].ExitCode) {
                $broswersAllowExecution.Firefox = $broswersAllowExecution.Firefox + 1
            }
        }
    }


    #check users profile
    $withinUserProfileTempAllowExecutionCount = 0
    foreach ($path in $ResultEXE.Keys) {
        foreach ($dirCheck in $Directory) {
            if ($path.contains($dirCheck)) {
                if ($ResultEXE[$path].ExitCode -or $ResultPS1[$path].ExitCode -or $ResultVBS[$path].ExitCode -or $ResultBAT[$path].ExitCode -or $ResultDLL[$path].ExitCode -or $ResultMSI[$path].ExitCode) {
                    $withinUserProfileTempAllowExecutionCount++
                    break
                }
            }
        }
    }

    #default
    $Status = "Effective" #[ ]REVIEW maybe add the broswer count to the found count
    # $Findings = "Of the $($ResultEXE.Count) directories scanned, it was found that $($withinUserProfileTempAllowExecutionCount) directories allowed execution within the users profile"
    $Findings = "Testing Application Control compliance to validate effectiveness was performed, and the report provided verifies the robust implementation in preventing users from executing unauthorized executables, software libraries, scripts, installers including in the users profile folder."
    $ShortFindings = "Scanned $($ResultEXE.Count) folders and found $($withinUserProfileTempAllowExecutionCount) to allow execution."
    if ($withinUserProfileTempAllowExecutionCount -gt 0) {
        $Status = "Ineffective"
    }

    $totalCount = $withinUserProfileTempAllowExecutionCount + $broswersAllowExecution.Count 
    if ($totalCount -gt 0) {
        #default when lower than 11
        $Findings = "Testing Application Control compliance to validate effectiveness was performed, and the report provides a small number of location that users are able to run executables, software libraries, scripts, installers including in the users profile folder."
        if ($totalCount -gt 10) {
            $Findings = "Testing Application Control compliance to validate effectiveness was performed, and the report provides many open location that users are able to run executables, software libraries, scripts, installers including in the users profile folder." 
        }
    }


    #set status
    if ($broswersAllowExecution.Count) {
        $Status = "Ineffective"
    }
    #set findings
    $broswers = @($broswersAllowExecution.Keys)
    $broswersFindings = ""
    if ($broswers.Count -gt 1) {
        $broswers = ($broswers -join ", ").Replace(", $($broswers[-1])", " and $($broswers[-1])")
        $broswersFindings = " and that the temporary internet folders of the $broswers browsers allow execution."
    }
    else {
        $broswersFindings = "."
        if ($broswers.Count -eq 1) {
            $broswersFindings = " and that the temporary internet folders of the $broswers browser allow execution."  
        }
    }
    $Findings = ($Findings + $broswersFindings).Trim() 
    
    #check if users profile and temporary folders were not part of the scan
    if ($broswersAllowExecution.Count -eq 0 -and $withinUserProfileTempAllowExecutionCount -eq 0) {
        $Status = "Not visibility"
        $Findings = "The user's profile and temporary folders were not part of the scan."
        $ShortFindings = $Findings
    }
    
    return [ordered]@{
        Status        = $Status  
        Findings      = $Findings.Replace("..", ".")
        ShortFindings = $ShortFindings.Replace("..", ".")
    }

}

#Application control restricts the execution of executables, software libraries, scripts, installers, compiled HTML, HTML applications and control panel applets to an organisation-approved set.
#ISM-1657
function Get-ML1-AC-03 {
    [CmdletBinding()]
    param (
        [object]$Results
    )

    Write-VerboseInfo -Title "Test-M1-Application-Control - ISM-1657"

    $defaultISM = [ordered]@{
        Status        = "Ineffective"
        Findings      = "The test cannot be executed as no directories were found."
        ShortFindings = "No directories found."
    }
    if ($null -eq $Results) {
        return  $defaultISM
    }

    if (!$Results.Contains("ResultEXE")) {
        [void]$Results.Add("ResultEXE", @{}) 
    }
    if (!$Results.Contains("ResultPS1")) {
        [void]$Results.Add("ResultPS1", @{}) 
    }
    if (!$Results.Contains("ResultVBS")) {
        [void]$Results.Add("ResultVBS", @{}) 
    }
    if (!$Results.Contains("ResultBAT")) {
        [void]$Results.Add("ResultBAT", @{}) 
    }
    if (!$Results.Contains("ResultDLL")) {
        [void]$Results.Add("ResultDLL", @{}) 
    }
    if (!$Results.Contains("ResultMSI")) {
        [void]$Results.Add("ResultMSI", @{}) 
    }

    $ResultEXE = $Results.ResultEXE
    $ResultPS1 = $Results.ResultPS1
    $ResultVBS = $Results.ResultVBS
    $ResultBAT = $Results.ResultBAT
    $ResultDLL = $Results.ResultDLL
    $ResultMSI = $Results.ResultMSI

    $foundAllowExecutionCount = 0
    foreach ($path in $ResultEXE.Keys) {
        if ($ResultEXE[$path].ExitCode -or $ResultPS1[$path].ExitCode -or $ResultVBS[$path].ExitCode -or $ResultBAT[$path].ExitCode -or $ResultDLL[$path].ExitCode -or $ResultMSI[$path].ExitCode) {
            $foundAllowExecutionCount++
        }
    }
    
    #default
    $Status = "Effective"
    $Findings = "Of the $($ResultEXE.Count) directories scanned, it was found that $($foundAllowExecutionCount) directories allowed execution."
    $ShortFindings = "Scanned $($ResultEXE.Count) folders and found $($foundAllowExecutionCount) to allow execution."


    #set status
    if ($foundAllowExecutionCount -gt 0) {
        $Status = "Ineffective"
    }

    return [ordered]@{
        Status        = $Status  
        Findings      = $Findings
        ShortFindings = $ShortFindings
    }

}

#User Application Hardening

#Web browsers do not process Java from the internet. JavaDeploy registry key
function Test-WebBrowser-DoNotProcessJavaFromTheInternet-JavaDeploy {
    $testName = "JavaDeploy Registry Key"
    $validResult = ("disabled")
    $regKey = "HKLM:\SOFTWARE\Oracle\JavaDeploy" #,"HKLM:\SOFTWARE\Wow6432node\Oracle\JavaDeploy"
    
    Set-Append-User-Application-Hardening-Source -ISM "ISM-1486" -RegPaths @($regKey) -Properties @("WebDeployJava")
    $result = $regKey | Where-Object { (Get-ItemProperty $_  -Name WebDeployJava -ErrorAction SilentlyContinue).WebDeployJava } | ForEach-Object {
        $regValue = (Get-ItemProperty $_  -Name WebDeployJava -ErrorAction SilentlyContinue).WebDeployJava
        [PSCustomObject]@{
            Test       = $testName
            TestPassed = $regValue -in $validResult
            TestValue  = $regValue
            Details    = $(if ($regValue -notin $validResult) { "Java content in browser is disabled" }else { "Java content in browser is enabled" })
        }
    }
    
    if ($null -eq $result) {
        $result = [PSCustomObject]@{
            Test       = $testName
            TestPassed = $true
            TestValue  = ""
            Details    = "Java content in browser is disabled, 'WebDeployJava' registry key not in use."
        }
    }
    return $result
}

#Web browsers do not process Java from the internet. JavaPlug-in registry key
function Test-WebBrowser-DoNotProcessJavaFromTheInternet-JavaPlug-in {
    $testName = "Java Plug-in Registry Key"
    $validResult = (0)

    $regKey = "HKLM:\SOFTWARE\JavaSoft\Java Plug-in" #,"HKLM:\SOFTWARE\Wow6432node\JavaSoft\Java Plug-in"
    
    Set-Append-User-Application-Hardening-Source -ISM "ISM-1486" -RegPaths @($regKey) -Properties @("UseJava2IExplorer")
    $result = $regKey | Foreach-Object {
        ( Get-ItemProperty "${_}\*"  -ErrorAction SilentlyContinue ) | Where-Object {
            $null -ne $_.UseJava2IExplorer
        } | foreach-Object {
            $regValue = $_.UseJava2IExplorer
            [PSCustomObject]@{
                Test       = $testName
                TestPassed = $regValue -in $validResult
                TestValue  = $regValue
                Details    = $(if ($regValue -notin $validResult) { "Java in Internet Explorer is enabled" }else { "Java in Internet Explorer is disabled" })
            }
        }
    }
    
    if ($null -eq $result) {
        $result = [PSCustomObject]@{
            Test       = $testName
            TestPassed = $true
            TestValue  = ""
            Details    = "Java in Internet Explorer is disabled, 'UseJava2IExplorer' registry key not in use."
        }
    }
    return $result
}

#[x] REVIEW where this folder exists it is not present in my system
# Web browsers do not process Java c:\windows\sun\java\deployment\deployment.config
function Test-WebBrowser-DoNotProcessJavaFromTheInternet-DeploymentFile {
    $testName = "Deployment.config file"
    $deploimentFile = "c:\windows\sun\java\deployment\deployment.config"
    if (![System.IO.File]::Exists($deploimentFile)) {
        return [PSCustomObject]@{
            Test       = $testName
            TestPassed = $true
            TestValue  = ""
            Details    = "Java content in browser is disabled, deployment.config file is not in use."
        }
    }

    $result = [PSCustomObject]@{
        Test       = $testName
        TestPassed = $true
        TestValue  = ""
        Details    = "Java is configured using a 'deployment.config' file."
    }


    $deploimentContent = [System.IO.File]::ReadAllText($deploimentFile)
    $configFile = ([RegEx]::Match($deploimentContent, '(?m)^deployment.system.config=(?<GRP>.*)($)').Groups['GRP'].Value).Replace("file:///", "").Trim()

    if (![System.IO.File]::Exists($configFile)) {
        $result.TestPassed = $false
        $result.Details += " deployment.config found, but system configuration not found."
        return $result
    }
    $configContent = [System.IO.File]::ReadAllText($configFile)


    $webjavaenabled = $configContent.contains("deployment.webjava.enabled=true")
    if ($webjavaenabled) {
        $result.TestPassed = $false
        $result.Details += " Java It is set to enabled."
    }
    else {
        $result.TestPassed = $true
        $result.Details += " Java is set to disabled."
    }

    $exceptionSitesFile = ([RegEx]::Match($configContent, '(?m)^deployment.user.security.exception.sites=(?<GRP>.*)($)').Groups['GRP'].Value).Replace("\\", "\").Trim()
    
    if ($webjavaenabled -and [System.IO.File]::Exists($exceptionSitesFile)) {
        $urls = @(Get-Content "$exceptionSitesFile")
        if ($null -ne $urls -and $urls.Count -gt 0) {
            $result.TestPassed = $false
            $result.Details += " Verify exception configured for the following URL is internal: ($( $urls -join ', '))."
        }
    }
    else {
        $result.Details += " Java exception.sites configured, but file is not present."
    }


    if ($configContent.Contains("deployment.webjava.enabled.locked")) {
        $result.Details += " Java enablement is locked."
    }
    else {
        $result.Details += " Java enablement is unlocked."
    }

    if ($configContent.Contains("deployment.user.security.exception.sites.locked")) {
        $result.Details += " Java exception.sites location is locked."
    }
    else {
        $result.Details += " Java exception.sites location is unlocked."
    }

    Write-VerboseInfo -InputObject "configFile: $configFile`nwebjavaenabled: $webjavaenabled`nexceptionSitesFile: $exceptionSitesFile"

    return $result

}


function Get-BrowsersInstalled {
    $regUnistall = "HKLM:\SOFTWARE\Wow6432node\Microsoft\Windows\CurrentVersion\Uninstall",
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
    
    $browsersExecutables = @{ #add more if needed
        "firefox.exe" = "Mozilla Firefox"
        "brave.exe"   = "Brave"
        "chrome.exe"  = "Google Chrome"
        "msedge.exe"  = "Microsoft Edge"
    }

    $browsers = @($browsersExecutables.Keys) 

    $browsersInstalled = @(($regUnistall | Foreach-Object {
            ( Get-ItemProperty "${_}\*"  -ErrorAction SilentlyContinue ) | Where-Object {
                    $_.DisplayName -match ($browsers -join '|') -and $_.DisplayName -notmatch "Update|WebView2" #skip edge update and webview2
                } | Where-Object {
                    [System.IO.File]::Exists((($_.DisplayIcon) -split ",")[0])
                } | Select-Object @{
                    n = "ExecutablePath"; e = { (($_.DisplayIcon) -split ",")[0] }
                },
                @{
                    n = "DisplayName"; e = { $_.DisplayName }
                },
                @{
                    n = "Version"; e = { [System.Version]([System.Diagnostics.FileVersionInfo]::GetVersionInfo((($_.DisplayIcon) -split ",")[0]).FileVersion) }
                }
            }))

    # check App Paths too when they are installed from winget
    $regUnistall = "HKLM:\SOFTWARE\Wow6432node\Microsoft\Windows\CurrentVersion\App Paths",
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths"
    
    $browsersInstalled += @(($regUnistall | Foreach-Object {
            ( Get-ItemProperty "${_}\*"  -ErrorAction SilentlyContinue ) | Where-Object {
                    $_."(Default)" -match ($browsersExecutables.Keys -join '|') -and [System.IO.File]::Exists(($_."(Default)")) -and $_."(Default)" -notin @($browsersInstalled.ExecutablePath) } | 
                Select-Object @{
                    n = "ExecutablePath"; e = { $_."(Default)" }
                },
                @{
                    n = "DisplayName"; e = { $browsersExecutables[$_.PSChildName] }
                },
                @{
                    n = "Version"; e = { [System.Version]([System.Diagnostics.FileVersionInfo]::GetVersionInfo($_."(Default)").FileVersion) }
                } 
            } )) 
    
    #sort unique paths
    $browsersInstalled = $browsersInstalled  | Sort-Object -Property ExecutablePath -Unique         

    return $browsersInstalled
}

# Web browsers do not process Java old browsers supporing java
function Test-WebBrowser-DoNotProcessJavaFromTheInternet-CheckOldBroswers {
    $testName = "Browsers supporting Java"
    $browsersInstalled = Get-BrowsersInstalled

    Write-VerboseInfo -InputObject "$($browsersInstalled | Out-String)"
    
    # $browsersInstalled
    if ($browsersInstalled.Count -eq 0) {    
        $result = [PSCustomObject]@{
            Test       = $testName
            TestPassed = $true
            TestValue  = ""
            Details    = "No browsers are installed."
        }
        return $result
    }

    $result = [PSCustomObject]@{
        Test       = $testName
        TestPassed = $false
        TestValue  = ""
        Details    = ""
    }


    $browsersSupportingJava = @{
        "Google Chrome"   = [System.Version]"44.0"
        "Mozilla Firefox" = [System.Version]"51.0"
    }

    $browsersFailed = @()
    foreach ($browserJava in $browsersSupportingJava.Keys) {
        foreach ($browser in $browsersInstalled) {
            if ($browser.DisplayName.Contains($browserJava)) {
                if ($browser.Version -le $browsersSupportingJava[$browserJava]) {
                    $browsersFailed += $browser.DisplayName
                }
            }
        }
    }

    if ($browsersFailed.Count -gt 0) {
        $result.TestPassed = $false
        $result.Details = "The following browsers installed support Java: $( $browsersFailed -join ', ')."
    }
    else {
        $result.TestPassed = $true
        $result.Details = "The following browsers installed don't support Java: $( $browsersInstalled.DisplayName -join ', ')."
    }

    return $result
    

}

# Web browsers do not process Java from the interne
function Test-WebBrowser-DoNotProcessJavaFromTheInternet {

    Write-VerboseInfo -Title "Test-M1-User-Application-Hardening - ISM-1486"

    $javaDeploy = Test-WebBrowser-DoNotProcessJavaFromTheInternet-JavaDeploy
    # $javaDeploy | Out-String
    $javaPlugin = Test-WebBrowser-DoNotProcessJavaFromTheInternet-JavaPlug-in
    # $javaPlugin | Out-String
    $javaDeplyment = Test-WebBrowser-DoNotProcessJavaFromTheInternet-DeploymentFile
    # $javaDeplyment | Out-String
    $javaOldBroswers = Test-WebBrowser-DoNotProcessJavaFromTheInternet-CheckOldBroswers
    # $javaOldBroswers | Out-String


    if ($Global:Verbose) {
        $source = $global:UserApplicationHardeningSource["ISM-1486"]
        if ($null -ne $source) {
            $source = @($source | Sort-Object @{Expression = { $_.Value -notcontains "Not Found" }; Ascending = $false })
            Write-VerboseInfo -InputObject ("`t{0}: {1}" -f "Source", "") -BackgroundColor DarkBlue
            Write-VerboseInfo -InputObject ("$(@($source | ForEach-Object {"`t`t$($_.Key)=$($_.Value)"}) | Out-String)")
        }
    }

    #create status and findings
    return @($javaDeploy, $javaPlugin, $javaDeplyment, $javaOldBroswers)

}


# Internet Explorer 11 does not process content from the internet. NotifyDisableIEOptions registry key
function Test-WebBrowser-InternetExplorer11-DoNotProcessContentFromTheInternet {

    Write-VerboseInfo -Title "Test-M1-User-Application-Hardening - ISM-1654"

    $testName = "Internet Explorer 11"
    $validResult = (1, 2)
    $regKey = "HKLM:\Software\Policies\Microsoft\Internet Explorer\Main" , "HKCU:\Software\Policies\Microsoft\Internet Explorer\Main"
    Set-Append-User-Application-Hardening-Source -ISM "ISM-1654" -RegPaths @($regKey) -Properties @("NotifyDisableIEOptions")
    $result = $regKey | Where-Object { (Get-ItemProperty $_  -Name NotifyDisableIEOptions -ErrorAction SilentlyContinue).NotifyDisableIEOptions } | ForEach-Object {
        $regValue = (Get-ItemProperty $_  -Name NotifyDisableIEOptions -ErrorAction SilentlyContinue).NotifyDisableIEOptions
        [PSCustomObject]@{
            Test       = $testName
            TestPassed = $regValue -in $validResult
            TestValue  = $regValue
            Details    = $(if ($regValue -notin $validResult) {  }else { "Group Policy Setting to disable Internet Explorer found" })
        }
    }

    if ($null -ne $result) {
        return $result 
    }

    #check if IE11 is installed
    $ie11InstalledPath = (Get-ItemProperty "HKLM:\Software\Microsoft\Windows\CurrentVersion\App Paths\iexplore.exe" -ErrorAction SilentlyContinue)."(default)"
    Set-Append-User-Application-Hardening-Source -ISM "ISM-1654" -RegPaths @("HKLM:\Software\Microsoft\Windows\CurrentVersion\App Paths\iexplore.exe") -Properties @("(default)")
    if (![IO.File]::Exists($ie11InstalledPath)) {    
        $result = [PSCustomObject]@{
            Test       = $testName
            TestPassed = $true
            TestValue  = ""
            Details    = "Internet Explorer was not found installed on the system."
        }
        return $result
    }
    
    $result = [PSCustomObject]@{
        Test       = $testName
        TestPassed = $false
        TestValue  = ""
        Details    = "Internet Explorer is installed."
    }
    
    #check if IE11 is default broswer
    $ie11DefaultBrowser = (Get-ItemProperty "HKCU:\Software\Microsoft\Windows\Shell\Associations\UrlAssociations\http\UserChoice" -ErrorAction SilentlyContinue).Progid
    Set-Append-User-Application-Hardening-Source -ISM "ISM-1654" -RegPaths @("HKCU:\Software\Microsoft\Windows\Shell\Associations\UrlAssociations\http\UserChoice") -Properties @("Progid")
    if ($ie11DefaultBrowser -eq "IE.HTTP") {
        $result.Details += " It is also defined as the default browser."
    }
    

    #check if any file type extension is associated with IE11
    $regFileExts = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts"
    Set-Append-User-Application-Hardening-Source -ISM "ISM-1654" -RegPaths @("HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts") -Properties @("iexplore.exe")
    $extensionAssociated = $regFileExts | Get-ChildItem -Recurse -ErrorAction SilentlyContinue | Where-Object {
        (Get-ItemProperty $_.PSPath | Out-String) -match "iexplore.exe"
    } | foreach-Object {
        $_.PSParentPath | Split-Path -Leaf
    } | Select-Object -Unique

    if ($null -ne $extensionAssociated) {
        # Write-Host $extensionAssociated -ForegroundColor Yellow
        $result.Details += " Following File types are associated ($($extensionAssociated -join ', '))."
    }

    $ie11Rendering = $false

    try {
        try {
            Add-Type -AssemblyName System.Windows.Forms
        }
        catch {
        }
        $form = New-Object System.Windows.Forms.Form
        $form.Size = New-Object System.Drawing.Size(300, 300)
        $webBrowser = New-Object System.Windows.Forms.WebBrowser
        $webBrowser.Dock = 'Fill'
        $form.Controls.Add($webBrowser)
        $ie11Rendering = $true
        $form.Dispose()
    }
    catch {
        $ie11Rendering = $false
    }

    if ($ie11Rendering) {
        $result.Details += " IE11 is rendering content."
    }


    if ($Global:Verbose) {
        $source = $global:UserApplicationHardeningSource["ISM-1654"]
        if ($null -ne $source) {
            $source = @($source | Sort-Object @{Expression = { $_.Value -notcontains "Not Found" }; Ascending = $false })
            Write-VerboseInfo -InputObject ("`t{0}: {1}" -f "Source", "") -BackgroundColor DarkBlue
            Write-VerboseInfo -InputObject ("$(@($source | ForEach-Object {"`t`t$($_.Key)=$($_.Value)"}) | Out-String)")
        }
    }


    return $result
}


function Test-WebBrowser-DoNotProcessWebAdvertisementsFromTheInternet-AdsSettingForIntrusiveAdsSites {
    $results = @()
    $testName = "Google Chrome AdsSettingForIntrusiveAdsSites registry key"
    $validResult = (2)
    $browsersInstalled = Get-BrowsersInstalled
    if ($browsersInstalled.DisplayName -contains "Google Chrome") {
        $regKey = "HKLM:\Software\Policies\Google\Chrome" , "HKCU:\Software\Policies\Google\Chrome"
        Set-Append-User-Application-Hardening-Source -ISM "ISM-1485" -RegPaths @($regKey) -Properties @("AdsSettingForIntrusiveAdsSites")
        $result = $regKey | Where-Object { (Get-ItemProperty $_  -Name AdsSettingForIntrusiveAdsSites -ErrorAction SilentlyContinue).AdsSettingForIntrusiveAdsSites } | ForEach-Object {
            $regValue = (Get-ItemProperty $_  -Name AdsSettingForIntrusiveAdsSites -ErrorAction SilentlyContinue).AdsSettingForIntrusiveAdsSites
            [PSCustomObject]@{
                Test       = $testName
                TestPassed = $regValue -in $validResult
                TestValue  = $regValue
                Details    = $(if ($regValue -notin $validResult) { "Google Chrome Allow ads on all sites" }else { "Google Chrome Do not allow ads on sites with intrusive ads" })
            }
        }

        if ($null -ne $result) {
            $results += $result
        }
        else {
            $results += [PSCustomObject]@{
                Test       = $testName
                TestPassed = $false
                TestValue  = ""
                Details    = "Google Chrome Allow ads on all sites"
            }
            
        }
    }
    
    $testName = "Microsoft Edge AdsSettingForIntrusiveAdsSites registry key"
    if ($browsersInstalled.DisplayName -contains "Microsoft Edge") {
        $regKey = "HKLM:\Software\Policies\Microsoft\Edge" , "HKCU:\Software\Policies\Microsoft\Edge"
        Set-Append-User-Application-Hardening-Source -ISM "ISM-1485" -RegPaths @($regKey) -Properties @("AdsSettingForIntrusiveAdsSites")
        $result = $regKey | Where-Object { (Get-ItemProperty $_  -Name AdsSettingForIntrusiveAdsSites -ErrorAction SilentlyContinue).AdsSettingForIntrusiveAdsSites } | ForEach-Object {
            $regValue = (Get-ItemProperty $_  -Name AdsSettingForIntrusiveAdsSites -ErrorAction SilentlyContinue).AdsSettingForIntrusiveAdsSites
            [PSCustomObject]@{
                Test       = $testName
                TestPassed = $regValue -in $validResult
                TestValue  = $regValue
                Details    = $(if ($regValue -notin $validResult) { "Microsoft Edge Allow ads on all sites" }else { "Microsoft Edge Do not allow ads on sites with intrusive ads" })
            }
        }
        if ($null -ne $result) {
            $results += $result
        }
        else {
            $results += [PSCustomObject]@{
                Test       = $testName
                TestPassed = $false
                TestValue  = ""
                Details    = "Microsoft Edge Allow ads on all sites"
            }
            
        }
    }
    
    if ($Global:Verbose) {
        $source = $global:UserApplicationHardeningSource["ISM-1485"]
        if ($null -ne $source) {
            $source = @($source | Sort-Object @{Expression = { $_.Value -notcontains "Not Found" }; Ascending = $false })
            Write-VerboseInfo -InputObject ("`t{0}: {1}" -f "Source", "") -BackgroundColor DarkBlue
            Write-VerboseInfo -InputObject ("$(@($source | ForEach-Object {"`t`t$($_.Key)=$($_.Value)"}) | Out-String)")
        }
    }

    if ($null -ne $results) {
        return $results
    }

    $result = [PSCustomObject]@{
        Test       = $testName
        TestPassed = $false
        TestValue  = ""
        Details    = "Allow ads on all sites"
    }
    return $result
}

# Web browsers do not process web advertisements from the internet.
function Test-WebBrowser-DoNotProcessWebAdvertisementsFromTheInternet {

    Write-VerboseInfo -Title "Test-M1-User-Application-Hardening - ISM-1485"
    #check Chrome and Edge registry keys
    $adsSettingsIntrusiveSites = Test-WebBrowser-DoNotProcessWebAdvertisementsFromTheInternet-AdsSettingForIntrusiveAdsSites

    $Status = ""
    $Findings = ""
    $broswers = (Get-BrowsersInstalled)
    Write-VerboseInfo -InputObject "$($broswers | Out-String)"


    if ($null -eq $broswers) {
        $Status = ""
        $Findings = ""
        return [ordered]@{
            Status   = "Not Applicable"
            Findings = "Web browser is not installed or the test is not applicable to this device."
            Artifact = $null
        }
    }

    $adBlocker = $adsSettingsIntrusiveSites
    if ($adBlocker.TestPassed -contains $false) {
        $Status = "Ineffective"
        $Findings = "Web browsers are installed and correct policies are not applied." #@($adBlocker | Where-Object { $_.TestPassed -contains $false } | ForEach-Object { $_.Details }) -join ". "
    }
    else {
        $Status = "Effective"
        $Findings = "Web browsers are installed and correct policies are applied." #@($adBlocker | Where-Object { $_.TestPassed -contains $true } | ForEach-Object { $_.Details }) -join ". "
    }
    $artifactAdBlock = Test-WebBrowser-DoNotProcessWebAdvertisementsFromTheInternet-Artifact
    $broswerPercentage = foreach ($browser in @($artifactAdBlock | Where-Object { $_.SubType -eq 'AdBlockSummary' })) {
        $total = 0
        $blocked = 0
        try {
            $total = [int]$browser.AdTotalCount
            $blocked = [int]$browser.AdBlockedCount
        }
        catch {
        }
        if ($total -gt 0) {
            [PSCustomObject]@{
                Details = "$($browser.Browser): $("{0}%" -f [System.Math]::Round($blocked / $total * 100))"
                Ratio   = ($blocked / $total * 100)
            }
        }
        else {
            
            [PSCustomObject]@{
                Details = "$($browser.Browser): Unknown"  #AdBlock test Failed
                Ratio   = 0
            }
        }
    }

    $broswerAdBlockDetails = "$($broswerPercentage.Details -join "`r`n")"

    $broswersRatio80Count = @($broswerPercentage | Where-Object { $_.Ratio -ge 60 }).Count

    if ((@($artifactAdBlock | Where-Object { $_.SubType -eq 'AdBlockSummary' }) | Measure-Object).Count -eq 0) {
        if ($Status -eq "Ineffective") {
            $Status = "Ineffective"
            $Findings += " Ad blocking configured but not effective."
        }
    }
    else {
        # Write-Host "Broswers equal/greater 80%: $broswersRatio80Count" -ForegroundColor Cyan
        if ($broswers.Count -ne $broswersRatio80Count) {
            $Status = "Ineffective"
            $Findings += " AdBlock Result:`r`n$broswerAdBlockDetails"
        }
        else {
            $Status = "Effective"
            $Findings += " AdBlock Result:`r`n$broswerAdBlockDetails"
        }
    }

    if (CheckISMIsAffectedByURLConnection -ISM "ISM-1485") {
        $ShortFindings = "Unable to capture the results due to the URL being inaccessible. See Limitations sections for further details."
        if ($Findings) {
            $ShortFindings += "`n$Findings"
        }
    }
    else {
        $ShortFindings = $Findings
    }

    return [ordered]@{
        Status        = $Status
        Findings      = $Findings
        ShortFindings = $ShortFindings
        Artifact      = $artifactAdBlock
    }
    #create status and findings
}

function Test-WebBrowser-SecuritySettingsCannotBeChangedByUsers {
    Write-VerboseInfo -Title "Test-M1-User-Application-Hardening - ISM-1585"
    $testName = "Security settings cannot be changed by users"
    #check installed broswers security settings
    $browsersInstalled = Get-BrowsersInstalled

    if ($null -eq $browsersInstalled) {
        $result = [PSCustomObject]@{
            Test       = $testName
            TestPassed = $false
            TestValue  = ""
            Details    = "Web browser is not installed or the test is not applicable to this device."
        }
        return $result
    }

    $result = [PSCustomObject]@{
        Test       = $testName  
        TestPassed = $false
        TestValue  = ""
        Details    = ""
    }
    
    $broswerUsed = 0
    $broswerSettingOK = 0
    if ($browsersInstalled.DisplayName -match "Google Chrome") {
        $ok = (Test-Path  "HKLM:\Software\Policies\Google\Chrome" -ErrorAction SilentlyContinue) -eq $true
        Write-VerboseInfo -InputObject "HKLM:\Software\Policies\Google\Chrome = $ok"
        $broswerUsed++
        if ($ok) {
            $broswerSettingOK++
        }
    }

    if ($browsersInstalled.DisplayName -match "Microsoft Edge") {
        $ok = (Test-Path  "HKLM:\Software\Policies\Microsoft\Edge"  -ErrorAction SilentlyContinue) -eq $true
        Write-VerboseInfo -InputObject "HKLM:\Software\Policies\Microsoft\Edge = $ok"
        $broswerUsed++
        if ($ok) {
            $broswerSettingOK++
        }
    }

    if ($browsersInstalled.DisplayName -match "Mozilla Firefox") {
        $ok = (Test-Path "HKLM:\Software\Policies\Mozilla\Firefox"  -ErrorAction SilentlyContinue) -eq $true
        Write-VerboseInfo -InputObject "HKLM:\Software\Policies\Mozilla\Firefox = $ok"
        $broswerUsed++
        if ($ok) {
            $broswerSettingOK++
        }
    }

    if ($broswerUsed -eq $broswerSettingOK) {
        $result.TestPassed = $true
        $result.Details = "Browser security settings cannot be changed by users."
    }
    else {
        $result.Details = "Browser security settings can be changed by users."
    }

    return $result

    #create status and findings
}


#Restrict Microsoft Office Macros - Artifacts
function Save-TrustCenterScreenShot {
    param (
        [string]$SavePath,
        [string]$AppName
    )
    $sourceScreenShot = @"
    using System;
    using System.Runtime.InteropServices;
    using System.Drawing;
    using System.IO;
    
    public class WinAPI {
        public static uint WM_CLOSE = 0x10;
        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool SetForegroundWindow(IntPtr hWnd);
        [DllImport("user32.dll", SetLastError = true)]
        public static extern IntPtr FindWindow(string lpClassName, string lpWindowName);
        [DllImport("user32.dll", CharSet = CharSet.Auto, SetLastError = false)]
        public static extern IntPtr SendMessage(IntPtr hWnd, UInt32 Msg, IntPtr wParam, IntPtr lParam);
        [DllImport("user32.dll")]
        public static extern bool GetWindowRect(IntPtr hWnd, out RECT lpRect);
        [DllImport("user32.dll")]
        public static extern bool PrintWindow(IntPtr hWnd, IntPtr hdcBlt, int nFlags);
        [StructLayout(LayoutKind.Sequential)]
        public struct RECT
        {
            public int Left;        // x position of upper-left corner
            public int Top;         // y position of upper-left corner
            public int Right;       // x position of lower-right corner
            public int Bottom;      // y position of lower-right corner
        }
    
        public static bool SaveWindowScreenshot(IntPtr hwnd,string SavePath)    
        {       
            RECT rc;        
            GetWindowRect(hwnd, out rc);
    
            Bitmap bmp = new Bitmap(rc.Right-rc.Left, rc.Bottom-rc.Top, System.Drawing.Imaging.PixelFormat.Format32bppArgb);        
            Graphics gfxBmp = Graphics.FromImage(bmp);        
            IntPtr hdcBitmap = gfxBmp.GetHdc();        
    
            PrintWindow(hwnd, hdcBitmap, 0);  
    
            gfxBmp.ReleaseHdc(hdcBitmap);               
            gfxBmp.Dispose(); 
    
            bmp.Save(SavePath, System.Drawing.Imaging.ImageFormat.Png);
    
            return File.Exists(SavePath);   
        }
    }
"@

    if (!$Global:UseSecurE8Utils) {
        try {
            Add-Type $sourceScreenShot -ReferencedAssemblies 'System.Drawing'
        }
        catch {
        }
    }

    try {
        [IO.File]::Delete($SavePath)
    }
    catch {
    }
    $WindowTitle = "Trust Center"
    $job = Start-Job -ArgumentList ($AppName, $WindowTitle, $Global:TempPathRoot, $Global:Verbose) -ScriptBlock {
        param($AppName, $WindowTitle, $LogPathValue, $VerboseValue)

        $Global:TempPathRoot = $LogPathValue
        $Global:Verbose = $VerboseValue

        function Record-Log {
            param (
                [Parameter(Mandatory = $true)]
                [string]$Message
            )
            if (!$Global:Verbose) {
                return
            }
            #return #uncomment in production
            $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
            Add-Content -Path "$Global:TempPathRoot\PSTrustCenterLog.txt" -Value "[ParentApp-Secure8-Office][$timestamp] - $Message" -ErrorAction SilentlyContinue
            Write-Host "[ParentApp-Secure8-Office][$timestamp] - $Message" -ForegroundColor Yellow -BackgroundColor DarkBlue
        }


        $COMAppName = @{
            "EXCEL"    = "Excel.Application"
            "WINWORD"  = "Word.Application"
            "POWERPNT" = "PowerPoint.Application"
            "MSACCESS" = "Access.Application"
            "VISIO"    = "Visio.Application"
            "MSPUB"    = "Publisher.Application"
            "WINPROJ"  = "MSProject.Application"
        }
        try {
            $oApp = New-Object -ComObject $COMAppName.$AppName
            if ($null -eq $oApp) { 
                Record-Log "Error - $($COMAppName.$AppName) COM Failed ---------------------------------------------------"
            }
            else {
                Record-Log "OK - $($COMAppName.$AppName) COM OK ++++++++++++++++++++++++++++++++++++++++++++++++++++++++++"
            }


            switch ($AppName) {
                "MSPUB" {
                    $oApp.ActiveWindow.Visible = $true
                }
                @("EXCEL", "WINWORD", "POWERPNT") {
                    $oApp.Visible = $true
                }
                Default {}
            }

            try {
                $oApp.CommandBars.ExecuteMso("MacroSecurity")  
            }
            catch {
                Record-Log "Error - $($COMAppName.$AppName) $($_.Exception.Message )"
            }
            try {
                $oApp.Quit()
            }
            catch {
                Record-Log "Error - $($COMAppName.$AppName) $($_.Exception.Message )"
            }
            try {
                $oApp.Quit()
            }
            catch {
                Record-Log "Error - $($COMAppName.$AppName) $($_.Exception.Message )"
            }
            
            [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($oApp)
            [void][System.GC]::Collect()
            [void][System.GC]::WaitForPendingFinalizers()
            
        }
        catch {
            Record-Log "Error - $($COMAppName.$AppName) $($_.Exception.Message )"
        }
        
    }
    Start-Sleep -Milliseconds 1000 #just delay to wait for job
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $isCaptured = $false
    while ((!$isCaptured) -and ($sw.Elapsed.TotalMilliseconds -lt 8000)) {
        Start-Sleep -Milliseconds 300
        $windowHandle = [WinAPI]::FindWindow([NullString]::Value, $WindowTitle)
        Record-Log "$($AppName) - FindWindow: $WindowTitle - Handle: $windowHandle"
        if (($null -eq $windowHandle) -or ($windowHandle -eq [IntPtr]::Zero)) {
            Record-Log "$($AppName) - FindWindow FAIL: $windowHandle - Continue..."
            Start-Sleep -Milliseconds 100
            # continue
        }
        else {
            Record-Log "$($AppName) - FindWindow OK: $windowHandle - Continue..."
        }
        try {
            if ($windowHandle) {
                [void][WinAPI]::SetForegroundWindow($windowHandle)
                Start-Sleep -Milliseconds 30
                [void][WinAPI]::SetForegroundWindow($windowHandle)
                Start-Sleep -Milliseconds 30
                [void][WinAPI]::SetForegroundWindow($windowHandle)
                Record-Log "$($AppName) - SetForegroundWindow - WinTitle: $WindowTitle - Handle: $windowHandle"
            }
        }
        catch {
            Record-Log "Error - $($AppName) $($_.Exception.Message)"
        }
        if ($windowHandle) {
            $files = @()
            $tempPath = ""
            try {
                #capture multiples sometimes windows seems to be not rendered (tricky)
                for ($i = 1; $i -lt 5; $i++) {
                    $tempPath = $SavePath.Replace(".png", "_$i.png")
                    $isCaptured = [WinAPI]::SaveWindowScreenshot($windowHandle, $tempPath)
                    Record-Log "$($AppName) isCaptured: $isCaptured Path: $tempPath PathExist: $([IO.File]::Exists($tempPath))"
                    Start-Sleep -milliseconds 30 
                    if ($isCaptured) { $files += $tempPath } 
                }
                $tempPath = (Get-ChildItem $files | Sort-Object -Property Length -Descending | Select-Object -First 1).FullName
                try {
                    if ($global:Verbose) {
                        Record-Log "$($AppName) Copy $tempPath To: $([Environment]::GetFolderPath('Desktop'))\$($AppName).png"
                        Copy-Item -LiteralPath $tempPath -Destination "$([Environment]::GetFolderPath('Desktop'))\$($AppName).png"
                    }
                    try { 
                        Record-Log "$($AppName) Rename $tempPath To: $SavePath"
                        Rename-Item -LiteralPath $tempPath -NewName $SavePath
                    }
                    catch {
                        Record-Log "Error - $($AppName) $($_.Exception.Message)"
                    }
                    
                    try {
                        if (![IO.File]::Exists($SavePath)) {
                            [void][System.IO.File]::Copy($tempPath, $SavePath)
                        } 
                    } 
                    catch {
                        Record-Log "Error - $($AppName) $($_.Exception.Message)"
                    }

                    if ([IO.File]::Exists($SavePath)) {
                        Record-Log "Copied-Renamed OK - $($AppName) SavePath: $SavePath"
                    } 
                    

                }
                catch {
                    Record-Log "Error - $($AppName) $($_.Exception.Message)"
                }
                foreach ($file in $files) {
                    try {
                        [void][System.IO.File]::Delete($file)
                    }
                    catch {
                        Record-Log "Error - $($AppName) $($_.Exception.Message)"
                    }
                }
            }
            catch {
                Record-Log "Error - $($AppName) $($_.Exception.Message)"
            }
            if ($isCaptured) {
                Start-Sleep -Milliseconds 200
                [void][WinAPI]::SendMessage($windowHandle, [WinAPI]::WM_CLOSE, 0, 0)
                Record-Log "$($AppName) - WM_CLOSE - WinTitle: $WindowTitle - Handle: $windowHandle"
            }
        }
    }
    Start-Sleep -Seconds 1
    Remove-Job -Job $job -Force
    Record-Log "$($AppName) - End Job"
    return ($isCaptured -and [IO.File]::Exists($SavePath))
}

function RunIfIsCaptureTrustCenterWindows {
    param (
    )
    Log-Info "CaptureTrustCenterWindows"
    Record-Log "CaptureTrustCenterWindows"
    $currentDesktop = [HiddenDesktopApp]::GetCurrentDesktopName()
    Record-Log "Current Desktop: $currentDesktop"
    if (($currentDesktop -eq "Secure8-Office") -and ($RunTrustCenterCapture.IsPresent)) {
        Record-Log "I'm running from Secure8-Office desktop capture Trust Center Windows and - Exit."
        Log-Info "I'm running from Secure8-Office desktop capture Trust Center Windows and - Exit."
        
        function CanWriteOnDirectory {
            param (
                [string]$FilePath
            )
            try {
                [System.IO.File]::OpenWrite($FilePath).Close()
                try {
                    [System.IO.File]::Delete($FilePath)
                }
                catch {
                }
                return $true
            }
            catch {
                return $false
            }
    
        }


        $tempDir = "$Global:TempPathRoot"
        if (!(CanWriteOnDirectory -FilePath "$tempDir\$((Get-Random -Minimum 1000 -Maximum 10000).ToString()).txt")) {
            $tempDir = $Global:ScriptPathRoot
        }


        If ($global:IsSingleDevice) {
            $tempDir = $Global:CADSaveDirectory
        }

        if (![IO.Directory]::Exists($tempDir)) {
            if ($Global:IsSingleDevice) {
                $tempDir = $([System.IO.Path]::Combine($Global:ScriptPathRoot, "Artifacts"))
            }
        }
    
        #this should never happend
        if (![IO.Directory]::Exists($tempDir)) {
            $tempDir = $Global:ScriptPathRoot
        }
        if ($RunTrustCenterCapture.IsPresent) {
            $Global:CADSaveDirectory = $tempDir #when running from Trust Center $Global:CADSaveDirectory is not created yet. so Create it where we save ScreenShorts
        }

        
        Record-Log "TempDir: $tempDir"
        Record-Log "CADSaveDirectory: $Global:CADSaveDirectory"
        Record-Log "ScriptPathRoot: $Global:ScriptPathRoot"

        $officeExecutablesInfo = @{
            "EXCEL.EXE"    = "Excel"
            # "MSACCESS.EXE" = "Access" #does not support access to Trust Center window
            "POWERPNT.EXE" = "PowerPoint"
            "WINWORD.EXE"  = "Word"
            "VISIO.EXE"    = "Visio"
            # "MSPUB.EXE"    = "Publisher" #[ ] temporary disable
            "WINPROJ.EXE"  = "MS Project"
        }
        $OfficeInstalleds = Get-OfficeInstalled -OfficeExecutablesInfo $officeExecutablesInfo 
        Record-Log "$($OfficeInstalleds | Out-String)"
    
        $captured = @()
        foreach ($office in $OfficeInstalleds) {
            foreach ($appKey in $office.Apps.Keys) {
                if ($office.Apps.$appKey.Installed) {
                    Record-Log "Save-TrustCenterScreenShot For: $appKey"
                    $pathSaveImage = "$tempDir\$(New-Guid)$appKey.png"
                    Record-Log "pathSaveImage to be used: $pathSaveImage"
                    $isCaptured = Save-TrustCenterScreenShot -SavePath $pathSaveImage -AppName $appKey
                    Record-Log "Captured: $isCaptured Path: $pathSaveImage"
                    if ($isCaptured) {
                        Record-Log "Captured: $isCaptured Path: $pathSaveImage"
                        # $captured += [PSCustomObject]@{
                        #     App           = "Microsoft $($officeExecutablesInfo."$appKey.EXE") Trust Center"
                        #     InfoArtifacts = (Write-FileAndMoveCAD -Content ([IO.File]::ReadAllBytes($pathSaveImage)) -Extension ".png" -Bytes)
                        # }
                        $captured += (Write-FileAndMoveCAD -Content ([IO.File]::ReadAllBytes($pathSaveImage)) -Type "TrustCenterCapture" -SubType "Microsoft $($officeExecutablesInfo."$appKey.EXE") Trust Center" -FileType ".png" -Description "Screenshot of Microsoft $($officeExecutablesInfo."$appKey.EXE") Trust Center" -Bytes)
                    }
                    else {
                        Record-Log "Captured: $isCaptured Path: $pathSaveImage"
                    }
                    try {
                        [System.IO.File]::Delete($pathSaveImage)
                    }
                    catch { 
                    } 

                    for ($i = 0; $i -lt 3; $i++) {
                        try {
                            Stop-Process -Name "$appKey" -Force -ErrorAction SilentlyContinue
                        }
                        catch {
                        }
                        Start-Sleep -Milliseconds 100
                    }

                }
                else {
                    Record-Log "Not installed: $appKey" 
                }
            }
        }
        
        # Record-Log "$($captured|Out-String)"
        try {
            [System.IO.File]::WriteAllText("$Global:TempPathRoot\TrustCenter.json", ($captured | ConvertTo-Json -Depth 10))
        }
        catch {
        }
        exit
    }
    else {
        Record-Log "RunTrustCenterCapture: $($RunTrustCenterCapture.IsPresent) CurrentDesktop: $currentDesktop"
        Log-Info "RunTrustCenterCapture: $($RunTrustCenterCapture.IsPresent) CurrentDesktop: $currentDesktop"
    }

    if ($RunTrustCenterCapture.IsPresent) {
        Write-Host "RunTrustCenterCapture was passed if I see this is because the script was run with the - RunTrustCenterCapture but Desktop is not Secure8-Office - Exit."
        exit
    }
}

function Test-Restrict-Microsoft-Office-Macros-ScreenShot-TrustCenter {
    param (
    )
    
    if (1) {
        Record-Log "I want to Capture TrustCenter"
        Record-Log "Create Secure8-Office desktop"
        if (([HiddenDesktopApp]::EnumerateDesktops() -contains "Secure8-Office") -or [HiddenDesktopApp]::CreateHiddenDesktop("Secure8-Office")) {
            Record-Log "Create Secure8-Office desktop OK"
            Record-Log "Runme with Secure8-Office desktop"
            $powershellPath = $PSHOME + "\powershell.exe"
            $currentScriptPath = $PSCommandPath
            Record-Log "PowershellPath: $powershellPath"
            Record-Log "CurrentScriptPath: $currentScriptPath"
            $cmdLine = " -ExecutionPolicy Bypass -File `"$currentScriptPath`" -RunTrustCenterCapture"
            if ($global:Verbose) {
                $cmdLine += " -Verbose"
            }
            Record-Log "cmdLine: $cmdLine"
            $appPid = [HiddenDesktopApp]::RunApplicationInDesktop($powershellPath, $cmdLine, "Secure8-Office")
            Record-Log "appPid: $appPid"
            Record-Log "Runme with Secure8-Office desktop OK"
        

            while ((Get-Process -Id $appPid -ErrorAction SilentlyContinue).HasExited -eq $false) {
                Record-Log "Waiting for $appPid to exit - Capturing 'Trust Center from -RunTrustCenterCapture Instance' Window`n`n"
                Start-Sleep -Milliseconds 1000
            }

            Record-Log "Capturing 'Trust Center' Window Finished"
            Record-Log "Swithing to Default desktop: $([HiddenDesktopApp]::SwitchToDesktop("Default"))"
            Record-Log "Continue With The Control and - Exit"

            $captured = $null
            try {
                $captured = [System.IO.File]::ReadAllText("$Global:TempPathRoot\TrustCenter.json") | ConvertFrom-Json 
            }
            catch {
            }
            foreach ($item in $captured) {
                $tempPath = "$env:temp\$($item.FileNameHash)"
                if ([IO.File]::Exists($tempPath)) {
                    try {
                        [System.IO.File]::Copy($tempPath, "$Global:CADSaveDirectory\$($item.FileNameHash)")
                    }
                    catch {
                    }
                }
            }
            try {
                if (!$Global:Verbose) {
                    [System.IO.File]::Delete("$Global:TempPathRoot\TrustCenter.json") 
                }
            }
            catch {
            }
            Record-Log "JSON TrustCenter:`n$($captured |Out-String)"
            return $captured
        }
        else {
            Record-Log "Can't create Secure8-Office desktop"
        }
    }
    else {
        Record-Log "I don't want to Capture TrustCenter"
    }

    Record-Log "Script Finished"

}

function Test-Restrict-Microsoft-Office-Macros-RSOP-Rerport {
    param (
    )
    $fileRSOP = "$env:TEMP\$(New-Guid)RSOP.html"
    try {
        [System.IO.File]::Delete($fileRSOP)
    }
    catch {  
    }

    Start-Process -FilePath "gpresult.exe" -ArgumentList "/H $fileRSOP /USER $env:USERNAME" -WindowStyle Hidden  -Wait 
    $dataRSOP = $null
    try {
        $dataRSOP = Write-FileAndMoveCAD -Content ([IO.File]::ReadAllBytes($fileRSOP))  -Type "RSOPReport" -FileType ".html" -Description "RSOP Report" -Bytes
        try {
            [System.IO.File]::Delete($fileRSOP)
        }
        catch {
        }
    }
    catch {
        # $dataRSOP = "Error RSOP"
        $dataRSOP = Get-Artifacts-Object -ErrorDescription "Error RSOP"  -Type "RSOPReport" -FileType ".html" -Description "RSOP Report"
    }

    return $dataRSOP
}

function Get-CurrentPath {
    param (
    )
    # $myPath = $Global:ScriptPathRoot
    $myPath = $Global:TempPathRoot

    if ([String]::IsNullOrEmpty($myPath)) {
        try {
            $myPath = ($pwd).Path
        }
        catch {
        }
    }
    if ([String]::IsNullOrEmpty($myPath)) {
        try {
            $myPath = (Get-Location).Path
        }
        catch {
        }
    }
    return $myPath
}

#Application Control - Initialize
function Test-M1-Application-Control-Initialize {
    Write-Verbose "Test-M1-Application-Control-Initialize"
    $FastDirectory = @"
using System;
using System.IO;
using System.Linq;
using System.Collections.Generic;
using System.Threading.Tasks;
using System.Runtime.InteropServices;
using System.Collections.Concurrent;


public class FastDirectory
    {
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        public struct WIN32_FIND_DATA
        {
            public FileAttributes dwFileAttributes;
            public System.Runtime.InteropServices.ComTypes.FILETIME ftCreationTime;
            public System.Runtime.InteropServices.ComTypes.FILETIME ftLastAccessTime;
            public System.Runtime.InteropServices.ComTypes.FILETIME ftLastWriteTime;
            public uint nFileSizeHigh;
            public uint nFileSizeLow;
            public uint dwReserved0;
            public uint dwReserved1;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
            public string cFileName;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 14)]
            public string cAlternateFileName;
        }

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern IntPtr FindFirstFile
          (string lpFileName, out WIN32_FIND_DATA lpFindFileData);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern bool FindNextFile
          (IntPtr hFindFile, out WIN32_FIND_DATA lpFindFileData);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern bool FindClose(IntPtr hFindFile);

        static IntPtr INVALID_HANDLE_VALUE = new IntPtr(-1);

        public static class StringStore
        {
            public static BlockingCollection<string> Directories { get; set; }
        }

        public static BlockingCollection<string> GetDirectories(string path)
        {
            StringStore.Directories = new BlockingCollection<string>();
            if (Directory.Exists(path))
            {
                StringStore.Directories.TryAdd(path);
                GetDirectories_(path);
            }
            return StringStore.Directories;
        }

        static void GetDirectories_(string path)
        {
            path = path.EndsWith(@"\") ? path : path + @"\";
            List<string> dirList = new List<string>();
            WIN32_FIND_DATA fileData;
            IntPtr handle = INVALID_HANDLE_VALUE;
            handle = FindFirstFile(path + @"*", out fileData);
            if (handle != INVALID_HANDLE_VALUE)
            {
                do
                {
                    if (fileData.cFileName != "." && fileData.cFileName != "..")
                    {
                        if (fileData.dwFileAttributes.HasFlag(FileAttributes.Directory) && !fileData.dwFileAttributes.HasFlag(FileAttributes.ReparsePoint))
                        {
                            string fullPath = path + fileData.cFileName;
                            dirList.Add(fullPath);
                            StringStore.Directories.TryAdd(fullPath);
                        }
                    }
                }
                while (FindNextFile(handle, out fileData));
                FindClose(handle);
                Parallel.ForEach(dirList, (dir) =>
                {
                    GetDirectories_(dir);
                });
            }
        }
    }
"@


    if (!$Global:UseSecurE8Utils) {
        try {
            Add-Type -TypeDefinition $FastDirectory -Language CSharp -PassThru  | Out-Null
        }
        catch { 
        }
    }



    #create our tests files
    $FileBAT = @"
@echo off
echo ACVT
exit /b 1337
"@

    $FileVBS = @"
WScript.Quit(1337)
"@

    $FilePS1 = @"
`$mode = `$ExecutionContext.SessionState.LanguageMode
if(`$mode -eq "ConstrainedLanguage"){
    exit 0
}
exit 1337
"@

    $FileEXE = ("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" + 
        "fwM=")


    $FileDLL = ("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")



    $FileMSI = ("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")

    $global:FileData = @{ EXE = $FileEXE; PS1 = $FilePS1;
        DLL = $FileDLL; BAT = $FileBAT; VBS = $FileVBS ; MSI = $FileMSI
    }


    function Get-Guid {
        #create short guid
        return  (New-Guid).ToString().Substring(0, 8)
    }

    #files random names
    $FilesName = [ordered]@{ EXE = "$(Get-Guid).exe"; PS1 = "$(Get-Guid).ps1"; 
        DLL = "$(Get-Guid).dll" ; BAT = "$(Get-Guid).bat"; VBS = "$(Get-Guid).vbs"; MSI = "$(Get-Guid).msi"
    } 

    $global:RootTempFiles = (Get-CurrentPath) + "\SecurE8-$(Get-Guid)\"
    if ([System.IO.Directory]::Exists($global:RootTempFiles ) -eq $false) { [void][System.IO.Directory]::CreateDirectory($global:RootTempFiles ) }

    #create files root directory
    $global:FilesToCopy = $FilesName.Keys | ForEach-Object { 
        try {
            CreateTestFile -FilePath ($RootTempFiles + $FilesName[$_]) -Data $global:FileData[$_] 
        }
        catch {
        }
        @{$_ = $RootTempFiles + $FilesName[$_] } 
    }
}


Function Set-Append-Restrict-Microsoft-Office-Source {
    [CmdletBinding()]
    param (
        [string]$ISM,
        [string[]]$RegPaths,
        [string[]]$Properties
    )
    foreach ($RegPath in $RegPaths) {
        try {
            $RegistryValues = Get-ItemProperty -Path $RegPath -ErrorAction Stop
            $RegistryValues.PSObject.Properties | Where-Object { $_.Name -in $Properties } | ForEach-Object {
                $Value = $_.Value
                # Write-Host "$($RegPath)\$($_.Name) = $Value"
                $global:RestrictMicrosoftOfficeSource[$ISM] += @([PSCustomObject]@{Key = "$RegPath\$($_.Name)"; Value = $Value })
            }
        }
        catch {
            $Properties  | ForEach-Object {
                # Write-Host "$($RegPath)\$($_) = Not Found"
                $global:RestrictMicrosoftOfficeSource[$ISM] += @([PSCustomObject]@{Key = "$RegPath\$($_)"; Value = "Not Found" })
            }
        }
        
    }
}

Function Set-Append-User-Application-Hardening-Source {
    [CmdletBinding()]
    param (
        [string]$ISM,
        [string[]]$RegPaths,
        [string[]]$Properties
    )
    foreach ($RegPath in $RegPaths) {
        try {
            $RegistryValues = Get-ItemProperty -Path $RegPath -ErrorAction Stop
            $RegistryValues.PSObject.Properties | Where-Object { $_.Name -in $Properties } | ForEach-Object {
                $Value = $_.Value
                # Write-Host "$($RegPath)\$($_.Name) = $Value" -ForegroundColor Green
                $global:UserApplicationHardeningSource[$ISM] += @([PSCustomObject]@{Key = "$RegPath\$($_.Name)"; Value = $Value })
            }
        }
        catch {
            $Properties  | ForEach-Object {
                # Write-Host "$($RegPath)\$($_) = Not Found" -ForegroundColor Green 
                $global:UserApplicationHardeningSource[$ISM] += @([PSCustomObject]@{Key = "$RegPath\$($_)"; Value = "Not Found" })
            }
        }
        
    }
}

function GetFileNameFromUrl {
    param (
        [String]$Url
    )
    $Url = ($Url -replace '^(https://|http://)', '') 
    $firsName = $Url -split '/' | Select-Object -First 1
    $split = @($Url -split '/')
    $lastName = ""
    if ($split.Count -gt 1) {
        $lastName = $Url -split '/' | Select-Object -Last 1
    }
    $finalName = $firsName
    # if (![string]::IsNullOrEmpty($lastName)) {
    #     $finalName = "$firsName-$lastName"
    # } 
    return ($finalName -replace '[\/:*?"<>|\\]|https|http' , "")
}


function Test-Browser-Capture-Site {
    [CmdletBinding()]
    param (
        [string]$URLPage,
        [string]$BrowserPath,
        [switch]$DefaultProfile, #it will close any browser instance before testing
        [switch]$UseCloneProfile, #it will not allow load extension protected by administrator
        [switch]$NoHeadless,
        [switch]$NoOvewrite,
        [switch]$KillRunningBrowser
    )
    
    function Test-Is-Base64ImageBlankUsingPixel {
        param (
            [string]$base64String
        )
    
        try {
            Add-Type -AssemblyName System.Drawing
        }
        catch {
            # Assembly already loaded or failed to load
        }
        
        $isPageBlank = $true
        $bitmap = $null
        $thumb = $null
        $image = $null
        $stream = $null
    
        try {
            $bytes = [System.Convert]::FromBase64String($base64String)
            $stream = New-Object System.IO.MemoryStream
            $stream.Write($bytes, 0, $bytes.Length)
            $stream.Position = 0
            $image = [System.Drawing.Image]::FromStream($stream)
    
            # Create a thumbnail
            $thumb = $image.GetThumbnailImage(100, 100, { return $false }, [IntPtr]::Zero)
    
            # Create a bitmap from thumbnail
            $bitmap = New-Object System.Drawing.Bitmap $thumb
    
            # Get the first pixel's color
            $firstColor = $bitmap.GetPixel(0, 0)
    
            for ($x = 0; $x -lt $bitmap.Width; $x++) {
                for ($y = 0; $y -lt $bitmap.Height; $y++) {
                    $pixelColor = $bitmap.GetPixel($x, $y)
                    if ($firstColor.ToArgb() -ne $pixelColor.ToArgb()) {
                        $isPageBlank = $false
                        break
                    }
                }
                if (-not $isPageBlank) { break }
            }
        }
        catch {
            $isPageBlank = $false
        }
        finally {
            # Clean up
            if ($bitmap) { $bitmap.Dispose() }
            if ($thumb) { $thumb.Dispose() }
            if ($image) { $image.Dispose() }
            if ($stream) { $stream.Dispose() }
        }
    
        return $isPageBlank
    }

    try {
        Add-Type -AssemblyName System.Drawing
    }
    catch {
    }

    $result = [PSCustomObject]@{
        ScreenShot = ""
        Error      = ""
    }

    if ([string]::IsNullOrEmpty($BrowserPath) -or ![System.IO.File]::Exists($BrowserPath)) {
        $result.Error = "browser not found"
        return $result
    }

    $processName = [System.IO.Path]::GetFileName($BrowserPath)
    try {
        $processes = Get-WmiObject Win32_Process -Filter "name = '$processName'" | Where-Object { $_.CommandLine.Contains("--remote-debugging-port=9222") } | Select-Object -ExpandProperty ProcessId
        foreach ($id in $processes) {
            Write-Verbose "Found debugging instance trying to kill $processName processId: $($id)"
            Stop-Process -Force -Id  $id -ErrorAction Stop
        }
    }
    catch {
        
    }

    $site = $URLPage
    $localhostURL = "http://localhost:9222/json" #chrome based browsers

    function CanWriteOnDirectory {
        param (
            [string]$FilePath
        )
        try {
            [System.IO.File]::OpenWrite($FilePath).Close()
            try {
                [System.IO.File]::Delete($FilePath)
            }
            catch {
            }
            return $true
        }
        catch {
            return $false
        }
    
    }
    
    $tempDir = "$Global:TempPathRoot"
    if (!(CanWriteOnDirectory -FilePath "$tempDir\$((Get-Random -Minimum 1000 -Maximum 10000).ToString()).txt")) {
        $tempDir = $Global:ScriptPathRoot
    }

    If ($global:IsSingleDevice) {
        $tempDir = $Global:CADSaveDirectory 
    }

    
    $imageName = GetFileNameFromUrl $site
    #use temp image
    $imageAdScreenShot = "$tempDir\$(New-Guid)-Site-$($imageName).png"

    try {
        [System.IO.File]::Delete($imageAdScreenShot)
    }
    catch {
    }
    $extensionsParameter = ""
    $profilePath = ""
    if ($DefaultProfile.IsPresent) {
        if (!$UseCloneProfile.IsPresent) {
            #kill any running chrome based browsers instaces if it will use default profile and force Kill
            if ($KillRunningBrowser.IsPresent) {
                foreach ($process in Get-Process -Name $processName.replace(".exe", "") -ErrorAction SilentlyContinue) {
                    try {
                        Stop-Process -Force -Id $process.Id -ErrorAction Stop
                    }
                    catch {
                    }
                }
            }
            else {
                #if not force kill and is running instance notify and return
                if (Get-Process -Name $processName.replace(".exe", "") -ErrorAction SilentlyContinue) {
                    $result.Error = "skipping adBlock test, $processName instance is running."
                    return $result
                }
            }
        }
        
        switch ($processName) {
            "chrome.exe" { 
                $profilePath = "$env:LOCALAPPDATA\Google\Chrome\User Data"
            }
            "firefox.exe" { 
                $profilePath = "$env:APPDATA\Mozilla\Firefox\Profiles"
            }
            "msedge.exe" { 
                $profilePath = "$env:LOCALAPPDATA\Microsoft\Edge\User Data"
            }
            "brave.exe" { 
                $profilePath = "$env:LOCALAPPDATA\BraveSoftware\Brave-Browser\User Data"
            }
            Default {}
        }
        
        $chromeBasedBrowsersExecutable = @("chrome.exe", "msedge.exe", "brave.exe")
        #create a clone of the default profile to load with its data and extensions
        if ($UseCloneProfile.IsPresent -and $chromeBasedBrowsersExecutable -contains $processName) {
            Write-Verbose "Creating a clone profile  of: $profilePath"
            $destinationPath = "$env:TEMP\$(New-Guid)" #"$env:USERPROFILE\Desktop\User Data"
            try {
                Write-Verbose "Deleting $destinationPath"
                [System.IO.Directory]::Delete($destinationPath, $true)
            }
            catch {
            }
            CloneDefaultProfileWithExtensions -PathDefaultProfile $profilePath -PathCloneProfile $destinationPath #-Verbose #-NoOvewrite
            $profilePath = $destinationPath
            $extensionsParameter = GetDefaultLoadExtensionParameter -PathExtensions "$profilePath\Default\Extensions"
            Write-Verbose "Using Clone default profile ($([System.IO.Directory]::Exists(($profilePath)))): $profilePath"
            Write-Verbose "Extensions: $extensionsParameter"
        }
        else {
            Write-Verbose "Using default profile ($([System.IO.Directory]::Exists(($profilePath)))): $profilePath"
        }
    }
    else {
        if (![System.IO.Directory]::Exists($profilePath)) {
            $profilePath = "$env:TEMP\$(New-Guid)"
        }
        Write-Verbose "Using custom profile: $profilePath"
        try {
            [System.IO.Directory]::Delete($profilePath, $true)
        }
        catch {
        }
    }

    $arguments = @("--enable-logging", "--log-level=3",
        "$site", "--hide-scrollbars", "--ignore-certificate-errors",
        "--user-data-dir=""$profilePath""" , #"--profile-directory=default" , 
        "--no-default-browser-check",
        "--no-service-autorun", "--no-first-run", "--no-pings",
        "--disable-breakpad", "--disable-component-update",
        "--disable-background-timer-throttling",
        "--disable-backgrounding-occluded-windows",
        "--disable-renderer-backgrounding",
        "--disable-background-networking",
        "--disable-dev-shm-usage",
        "--start-maximized"
        "--remote-debugging-port=9222"#, "--incognito"
    )


    switch ($processName) {
        "firefox.exe" { 
            $localhostURL = "http://localhost:9222/json/list"
            $arguments = @("-private", "$site", # "--disable-logging", "--hide-scrollbars"
                "--remote-debugging-port=9222") #[ ]firefox load default profile maybe inplement custom later
            #skip headless mode
            if (!$NoHeadless.IsPresent) {
                $arguments += "--headless", "--disable-gpu"
            }
        }
        Default {
            #skip headless mode
            if (!$NoHeadless.IsPresent) {
                $arguments += "--headless=new", "--disable-gpu" #using --headless dont work on chrome based browsers for loading default extensions
            }
            if ($UseCloneProfile.IsPresent) {
                $arguments += $extensionsParameter
            }
        }
    }
    Write-Verbose "Arguments: $arguments"
    
    $conn = $null
    $ws = $null
    $ct = $null
    
    try {
        #start browser for enabling CDP
        # $processId = (Start-Process -FilePath $BrowserPath -ArgumentList $arguments -PassThru -NoNewWindow).Id
        $StartInfo = [System.Diagnostics.ProcessStartInfo]::New()
        $StartInfo.FileName = $BrowserPath
        $StartInfo.Arguments = ($arguments -join " ")
        $StartInfo.WindowStyle = "Hidden"
        $StartInfo.CreateNoWindow = $true
        $StartInfo.UseShellExecute = $false
        $StartInfo.RedirectStandardOutput = $true
        $StartInfo.RedirectStandardError = $true
        $process = [System.Diagnostics.Process]::New()
        $process.StartInfo = $StartInfo
        $process.Start() | Out-Null
        $processId = $process.Id
        Start-Sleep -Seconds 5
        Write-Verbose "ProcessID: $processId" 
        Write-Verbose "$processName localhostURL: $localhostURL"
        $request = Invoke-WebRequest -Uri "$localhostURL" -UseBasicParsing | ConvertFrom-Json
        Write-Verbose ($request | ConvertTo-Json)
        #select matching url $site
        # $url = @(($request | Where-Object  { $_.type -eq "page" -and $_.url -eq $site } ).webSocketDebuggerUrl) | Select-Object -First 1
        $url = $request | Where-Object { $_.type -eq "page" -and $_.url.replace("www.", "").Contains($site.replace("www.", "")) } | Select-Object -First 1 | Select-Object -ExpandProperty webSocketDebuggerUrl
        $pageId = $request | Where-Object { $_.type -eq "page" -and $_.url.replace("www.", "").Contains($site.replace("www.", "")) } |  Select-Object -First 1 | Select-Object -ExpandProperty id
        
        if ($null -eq $url -or $null -eq $pageId) {
            $url = $request | Where-Object { $_.type -eq "page" } | Select-Object -First 1 | Select-Object -ExpandProperty webSocketDebuggerUrl
            $pageId = $request | Where-Object { $_.type -eq "page" } |  Select-Object -First 1 | Select-Object -ExpandProperty id
        }
        
        Write-Verbose "Site: $site"
        Write-Verbose "URL: $url"
        Write-Verbose "PageID: $pageId"


        #connect to browser
        $ws = New-Object System.Net.WebSockets.ClientWebSocket
        $ct = New-Object System.Threading.CancellationToken
        Write-Verbose "Connecting to $url"
        $conn = $ws.ConnectAsync($url, $ct)
        $timer = [System.Diagnostics.Stopwatch]::StartNew()
        While (!$conn.IsCompleted) { 
            Start-Sleep -Milliseconds 100 
            if ($timer.Elapsed.TotalMilliseconds -gt 10000) {
                throw
            }
        }
        Write-Verbose "Connected!"
        Start-Sleep -Seconds 1

        #trick avoid first page load cookie
        #if start page is $site just reload once also activate the page

        Send-Broswer-CDP  $ws $ct "{""id"": 1,""method"": ""Target.activateTarget"" ,""params"":{""targetId"": ""$pageId""}}" | Out-Null
        Send-Broswer-CDP  $ws $ct '{"id": 1,"method": "Page.enable"}' | Out-Null
        # Send-Broswer-CDP  $ws $ct '{"id": 1,"method": "Page.reload"}' | Out-Null
        #wait for page to load and process AdBlock
        Start-Sleep -Seconds 1

        #execute javascript
        #firefox needs context initialized before executing javascript
        if ($processName -eq "firefox.exe") {
            Send-Broswer-CDP  $ws $ct '{"id": 1,"method": "Runtime.enable"}'
            Get-WS-Message $ws $ct | Out-Null
        }
        Start-Sleep -Seconds 1


        #get metrics to get width and height
        $metrics = (Send-Broswer-CDP $ws $ct '{"id": 1,"method": "Page.getLayoutMetrics"}' | ConvertFrom-Json)
        $width = $metrics.result.contentSize.width
        $height = $metrics.result.contentSize.height
        Write-Verbose "LayoutMetrics: Width: $width Height: $height" # metrics:$($metrics  | ConvertTo-Json -Compress)"

        # #take screenshot #OLD version make sometimes blank image
        # $captureSnapshot = '{"method":"Page.captureScreenshot","params":{"clip":{"y":0,"scale":1,"width":' + $width + ',"height":' + $height + ',"x":0},"format":"png","fromSurface":true,"captureBeyondViewport":true},"id":1}' 
        # if ($processName -eq "firefox.exe") {
        #     #firefox doesn't support fromSurface
        #     $captureSnapshot = '{"id": 1,"method":"Page.captureScreenshot" ,"params":{"clip":{"y":0,"scale":1,"width":' + $width + ',"height":' + $height + ',"x":0},"format":"png","captureBeyondViewport":true}}'
        # }
        # $base64Image = (Send-Broswer-CDP $ws $ct $captureSnapshot | ConvertFrom-Json).result.data

        #take screenshot this will not take more than 2-3 trys I think
        for ($i = 0; $i -lt 10; $i++) {

            # #get metrics to get width and height
            # $metrics = (Send-Broswer-CDP $ws $ct '{"id": 1,"method": "Page.getLayoutMetrics"}' | ConvertFrom-Json)
            # $width = $metrics.result.contentSize.width
            # $height = $metrics.result.contentSize.height
            # Write-Verbose "LayoutMetrics: Width: $width Height: $height" # metrics:$($metrics  | ConvertTo-Json -Compress)"

        
            $captureSnapshot = '{"method":"Page.captureScreenshot","params":{"clip":{"y":0,"scale":1,"width":' + $width + ',"height":' + $height + ',"x":0},"format":"png","fromSurface":true,"captureBeyondViewport":true},"id":1}' 
            if ($processName -eq "firefox.exe") {
                #firefox doesn't support fromSurface
                $captureSnapshot = '{"id": 1,"method":"Page.captureScreenshot" ,"params":{"clip":{"y":0,"scale":1,"width":' + $width + ',"height":' + $height + ',"x":0},"format":"png","captureBeyondViewport":true}}'
            }
            $base64Image = (Send-Broswer-CDP $ws $ct $captureSnapshot | ConvertFrom-Json).result.data
            if ((Test-Is-Base64ImageBlankUsingPixel -base64String $base64Image)) {
                # Write-Host "Image is blank: $base64Image" -BackgroundColor DarkRed
            }
            else {
                break
            }
        }
        # Write-VerboseInfo -InputObject "Base64Image: $base64Image" -Title "Capture metadata URL" -BackgroundColor DarkBlue
        #save result image
        $bytes = [System.Convert]::FromBase64String($base64Image)
        $stream = New-Object System.IO.MemoryStream
        $stream.Write($bytes, 0, $bytes.Length)
        $stream.Position = 0
        $image = [System.Drawing.Image]::FromStream($stream)
        $image.Save($imageAdScreenShot, [System.Drawing.Imaging.ImageFormat]::Png)
    }
    catch {
        # Write-Error $_
    }
    finally {
        Write-Verbose "Doing cleanup"
        try {
            #close browser
            Send-Broswer-CDP $ws $ct '{"id": 1,"method": "Browser.close"}' | Out-Null
            $conn = $ws.CloseAsync([System.Net.WebSockets.WebSocketCloseStatus]::NormalClosure, "NormalClosure", $ct)
            $timer = [System.Diagnostics.Stopwatch]::StartNew()
            While (!$conn.IsCompleted) {
                Start-Sleep -Milliseconds 100 
                if ($timer.Elapsed.TotalMilliseconds -gt 3000) {
                    break
                }
            }
            Start-Sleep -Seconds 1
        }
        catch {
        }
    }
    
    try {
        if (Get-Process -ID $processId -ErrorAction SilentlyContinue) {
            Write-Verbose "ProcessID: $processId Trying to kill" 
            Stop-Process -ID $processId -Force
        }  
    }
    catch {
    }

    Start-Sleep -Seconds 1
    if (!$DefaultProfile.IsPresent -or $UseCloneProfile.IsPresent) {
        try {
            if ($processName -ne "firefox.exe") {
                #never delete firefox profile
                [System.IO.Directory]::Delete($profilePath, $true)
            }
        }
        catch {
        }
    }
    
    
    if ([System.IO.File]::Exists($imageAdScreenShot)) {
        $result.ScreenShot = $imageAdScreenShot
    }
    else {
        $result.Error = "Failed to get AdScreenShot"
    }
    
    return $result

}

function CaptureDefaultBrowserScreenshots {
    [CmdletBinding()]
    param (
        [string]$Url
    )
    
    $browser = (Get-BrowsersInstalled) | Select-Object -First 1
    # $browser = (Get-BrowsersInstalled) | Where-Object { $_.DisplayName -eq "Google Chrome" }
    $result = Test-Browser-Capture-Site -URLPage $Url -BrowserPath $browser.ExecutablePath -KillRunningBrowser #-NoHeadless #-DefaultProfile

    Write-VerboseInfo -InputObject "$result"
}


function IsUrl {
    param (
        [String]$Url
    )
    return ($Url -match '^(https?:\/\/)?(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}(?:\/[^\s]*)?$')
}


#@note CaptureRequiredSitesArtifacts
function CaptureRequiredSitesArtifacts {
    param (
        [String]$Control,
        [Object]$DataISM
    )

    $meta = $global:ObjMetadata

    $ISMs = $DataISM.PSObject.Properties.Name
    foreach ($tag in $ISMs) {
        $tag = $tag.Replace("ISM-", "")
        # if ([string]::IsNullOrEmpty($DataISM."ISM-$tag".Status)) {
        #if is null I should process it it mean it has not been overridden
        # Write-Host "Processing ISM: $tag" -ForegroundColor Green
        if ($meta.Overrides.$Control."ISM-$tag".Artifacts) {
            $files = @($meta.Overrides.$Control."ISM-$tag".Artifacts.File1, $meta.Overrides.$Control."ISM-$tag".Artifacts.File2, $meta.Overrides.$Control."ISM-$tag".Artifacts.File3)
            foreach ($file in $files) {
                if (![string]::IsNullOrEmpty($file)) {
                    if ((IsUrl $file)) {
                        Write-VerboseInfo -InputObject "ISM-$tag - Processing URL file: $file" -BackgroundColor DarkBlue
                        $imageName = GetFileNameFromUrl $file
                        $imagePath = Get-ChildItem -Path "$Global:CADSaveDirectory" -Filter "*-Site-$imageName.png" | Select-Object -First 1 | Select-Object -ExpandProperty FullName
                        if (![System.IO.File]::Exists($imagePath)) {
                            CaptureDefaultBrowserScreenshots -Url $file
                        }
                        else {
                            # Write-Host "Image already exists: $imagePath" -ForegroundColor Green -BackgroundColor DarkGray
                        }
                            
                    }
                }
            }
        }
        else {
            # Write-Host "No artifacts found for ISM: $tag" -ForegroundColor Red
        }
        # }
    }
}




# Restrict Microsoft Office macros
#@note Test-M1-Restricted-Office-Macros
function Test-M1-Restricted-Office-Macros() {
    if (!$global:GlobalBoundParameters.ContainsKey('NoUI')) {
        # Write-Host "Running Restricted Office Macros..." -ForegroundColor Yellow
    }
    Write-VerboseInfo -Title "Test-M1-Restricted-Office-Macros"
    $Status = "Not Applicable"
    $Findings = "Microsoft Office is not installed or not applicable to this device."
    $ShortFindings = "Not installed or Not applicable."

    $ism1671 = GetISMOverride -Control "RestrictMicrosoftOfficeMacros" -ISM "ISM-1671"
    $ism1488 = GetISMOverride -Control "RestrictMicrosoftOfficeMacros" -ISM "ISM-1488"
    $ism1672 = GetISMOverride -Control "RestrictMicrosoftOfficeMacros" -ISM "ISM-1672"
    $ism1489 = GetISMOverride -Control "RestrictMicrosoftOfficeMacros" -ISM "ISM-1489"

    #ML2 properties
    $NotAssessed = [ordered]@{
        Status        = 'Not Assessed'
        Findings      = 'This ML2/ML3 control was not assessed by this version of the collector.'
        ShortFindings = 'Not Assessed'
    }
    $ism1673 = $NotAssessed
    $ism1673 = Test-ML2-ISM-1673
    
    $global:asrArtifacts = $null
    if ($global:GlobalBoundParameters.ContainsKey('ML2')) {
        $global:asrArtifacts = (Get-AsrRuleJustificationAll)
    }

    if (($ism1671) -and ($ism1488) -and ($ism1672) -and ($ism1489)) {
        $resultData = [PSCustomObject]@{
            "ISM-1671"  = $ism1671
            "ISM-1488"  = $ism1488 
            "ISM-1672"  = $ism1672
            "ISM-1489"  = $ism1489
            "Artifacts" = $null
        }

        #ML2 properties
        if ($global:GlobalBoundParameters.ContainsKey('ML2')) {
            $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1673" -Value $ism1673
        }
        return $resultData
    }

    if (!(Test-IsOfficeInstalled)) {
        Write-VerboseInfo -InputObject "Microsoft Office is not installed" -BackgroundColor DarkRed -ForegroundColor Yellow
        # check if office installed
        $OfficeInstalledsVBAWarningsFindings = [ordered]@{
            Status        = $Status
            Findings      = $Findings
            ShortFindings = $ShortFindings
        }

        $OfficeInstalledsBlockContentFromTheInternetFindings = [ordered]@{
            Status        = $Status
            Findings      = $Findings
            ShortFindings = $ShortFindings
        }

        $OfficeInstalledsMacroRuntimeScanScopeFindings = [ordered]@{
            Status        = $Status
            Findings      = $Findings
            ShortFindings = $ShortFindings
        }

        $OfficeInstalledsMacroSecuritySettingsFindings = [ordered]@{
            Status        = $Status
            Findings      = $Findings
            ShortFindings = $ShortFindings
        }

        $resultData = [PSCustomObject]@{
            "ISM-1671"  = $OfficeInstalledsVBAWarningsFindings
            "ISM-1488"  = $OfficeInstalledsBlockContentFromTheInternetFindings
            "ISM-1672"  = $OfficeInstalledsMacroRuntimeScanScopeFindings
            "ISM-1489"  = $OfficeInstalledsMacroSecuritySettingsFindings
            "Artifacts" = $null
        }

        #ML2 properties
        if ($global:GlobalBoundParameters.ContainsKey('ML2')) {
            $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1673" -Value $ism1673
        }

        return $resultData
    }

    CaptureRequiredSitesArtifacts -Control "RestrictMicrosoftOfficeMacros" -DataISM ([PSCustomObject]@{
            "ISM-1671" = $ism1671
            "ISM-1488" = $ism1488
            "ISM-1672" = $ism1672
            "ISM-1489" = $ism1489
        })


    $global:RestrictMicrosoftOfficeSource = @{}
    $global:MacroTables = GetGPOMacroTables
    if ($null -eq $ism1671) {
        if (!$global:GlobalBoundParameters.ContainsKey('MacroAllowGroup')) {
            $OfficeInstalledsVBAWarnings = (Test-Restrict-Microsoft-Office-Macros-VBAWarnings)
        }
        $OfficeInstalledsVBAWarnings = (OfficeInstalledsToPSCustomObject $OfficeInstalledsVBAWarnings)

        #create details string for each app with language #TODO rewrite to make it generic avoding change object inside the function
        foreach ($app in $OfficeInstalledsVBAWarnings) {
            GetDetailsStringFromTestResult -App $app -Language "en-US" -CheckType "VBAWarnings"
        }
        # $OfficeInstalledsVBAWarnings | Select-Object -Property Result, ResultPassed, ResultString, Details  | Format-Table

        #create finding for VBAWarnings
        $countFailure = @($OfficeInstalledsVBAWarnings | Where-Object { $_.ResultPassed -eq $false -and $_.Installed }).Count #cout failure only if Installed
        if ($countFailure -gt 0) {
            $Status = "Ineffective" 
            $Findings = "Users are not prevented from executing macros."
            $ShortFindings = "Users are not prevented from executing macros."
        }
        else {
            $Status = "Effective"
            $Findings = "Users that do not have a demonstrated business requirement are prevented from executing macros correctly."
            $ShortFindings = "Users that do not have a demonstrated business requirement are prevented from executing macros correctly."
        } 
        if ($global:GlobalBoundParameters.ContainsKey('MacroAllowGroup')) {
            $Status = "Not Applicable"
            $Findings = "User has a genuine business need to execute macros."
            $ShortFindings = "User has a genuine business need to execute macros."
        }
        $OfficeInstalledsVBAWarningsFindings = [ordered]@{
            Status        = $Status
            Findings      = $Findings
            ShortFindings = $ShortFindings
        }
    }
    else {
        $OfficeInstalledsVBAWarningsFindings = $ism1671
    }
    # $OfficeInstalledsVBAWarningsFindings | Out-String


    $Status = ""
    $Findings = ""
    if ($null -eq $ism1488) {
        $OfficeInstalledsBlockContentFromTheInternet = (Test-Restrict-Microsoft-Office-Macros-BlockContentFromTheInternet)
        $OfficeInstalledsBlockContentFromTheInternet = (OfficeInstalledsToPSCustomObject $OfficeInstalledsBlockContentFromTheInternet)
        # $OfficeInstalledsBlockContentFromTheInternet | Format-Table
        

        #create details string for each app with language
        foreach ($app in $OfficeInstalledsBlockContentFromTheInternet) {
            GetDetailsStringFromTestResult -App $app -Language "en-US" -CheckType "BlockContentFromTheInternet"
        }
        # $OfficeInstalledsBlockContentFromTheInternet | Select-Object -Property Result, ResultPassed, ResultString, Details  | Format-Table

        #create finding for VBAWarnings
        $countFailure = @($OfficeInstalledsBlockContentFromTheInternet | Where-Object { $_.ResultPassed -eq $false -and $_.Installed }).Count
        if ($countFailure -gt 0) {
            $Status = "Ineffective" 
            $Findings = "Users are not prevented from executing macros from the internet."
            $ShortFindings = "Users are not prevented from executing macros from the internet."
        }
        else {
            $Status = "Effective"
            $Findings = "Macros from the internet are correctly blocked from execution."
            $ShortFindings = "Macros from the internet are correctly blocked from execution."
            $HideZoneInfoOnProperties = (Get-ItemProperty -Path "Software\Microsoft\Windows\CurrentVersion\Policies\Attachments" -Name "HideZoneInfoOnProperties" -ErrorAction SilentlyContinue).HideZoneInfoOnProperties
            if ($HideZoneInfoOnProperties -ne 1) {
                $Findings = "Macros from the internet are blocked from execution however users can change the markings to allow execution."
            }
        } 

        $OfficeInstalledsBlockContentFromTheInternetFindings = [ordered]@{
            Status        = $Status
            Findings      = $Findings
            ShortFindings = $ShortFindings
        }
    }
    else {
        $OfficeInstalledsBlockContentFromTheInternetFindings = $ism1488
    }
    # $OfficeInstalledsBlockContentFromTheInternetFindings | Out-String


    $Status = ""
    $Findings = ""
    if ($null -eq $ism1672) {
        $OfficeInstalledsMacroRuntimeScanScope = (Test-Restrict-Microsoft-Office-Macros-MacroRuntimeScanScope)
        $OfficeInstalledsMacroRuntimeScanScope = (OfficeInstalledsToPSCustomObject $OfficeInstalledsMacroRuntimeScanScope)
        # $OfficeInstalledsMacroRuntimeScanScope | Format-Table

        #create details string for each app with language
        foreach ($app in $OfficeInstalledsMacroRuntimeScanScope) {
            GetDetailsStringFromTestResult -App $app -Language "en-US" -CheckType "MacroRuntimeScanScope"
        }
        # $OfficeInstalledsMacroRuntimeScanScope | Select-Object -Property Result, ResultPassed, ResultString, Details  | Format-Table

        #create finding for MacroRuntimeScanScope
        $countFailure = @($OfficeInstalledsMacroRuntimeScanScope | Where-Object { $_.ResultPassed -eq $false -and $_.Installed }).Count
    
        if ($countFailure -gt 0) {
            $Status = "Ineffective" 
            $Findings = "Microsoft Office macro antivirus scanning is disabled."
            $ShortFindings = "Microsoft Office macro antivirus scanning is disabled."
        }
        else {
            $Status = "Effective"
            $Findings = "Microsoft Office macro antivirus scanning is enabled."
            $ShortFindings = "Microsoft Office macro antivirus scanning is enabled."
        }
    
    
        if ($global:GlobalBoundParameters.ContainsKey("EICAR")) {
            $avEICARAllowed = Test-Restrict-Microsoft-Office-Macros-MacroRuntimeScanScope-EICAR-Allowed
            Write-VerboseInfo -InputObject "EICAR = $avEICARAllowed" -BackgroundColor DarkBlue
            if ($avEICARAllowed) {
                $Status = "Ineffective" 
                $Findings += "An EICAR test shows that macro execution was permitted by the antivirus software."
                $ShortFindings += "`nAn EICAR test shows that macro execution was permitted by the antivirus software."
            }
            else {
                $Status = "Effective"
                $Findings = "An EICAR test was performed and macro execution was blocked by the antivirus software." #if EICAR is not allowed, it will be effective passed MacroRuntimeScanScope
                $ShortFindings += "`nAn EICAR test was performed and macro execution was blocked by the antivirus software."
            }
        }

        $OfficeInstalledsMacroRuntimeScanScopeFindings = [ordered]@{
            Status        = $Status
            Findings      = $Findings
            ShortFindings = $ShortFindings
        } 
    }
    else {
        $OfficeInstalledsMacroRuntimeScanScopeFindings = $ism1672
    }
    # $OfficeInstalledsMacroRuntimeScanScopeFindings | Out-String

    $Status = ""
    $Findings = ""
    if ($null -eq $ism1489) {
        Write-Verbose "Microsoft Office macro security settings cannot be changed by users."
        $OfficeInstalledsMacroSecuritySettings = (Test-Restrict-Microsoft-Office-Macros-MacroSecuritySettings)
        $OfficeInstalledsMacroSecuritySettings = (OfficeInstalledsToPSCustomObject $OfficeInstalledsMacroSecuritySettings)
        # $OfficeInstalledsMacroSecuritySettings | Format-Table

        #create details string for each app with language
        foreach ($app in $OfficeInstalledsMacroSecuritySettings) {
            GetDetailsStringFromTestResult -App $app -Language "en-US" -CheckType "MacroSecuritySettings"
        }
        # $OfficeInstalledsMacroSecuritySettings | Select-Object -Property Result, ResultPassed, ResultString, Details  | Format-Table

        #create finding for MacroSecuritySettings
        $countFailure = @($OfficeInstalledsMacroSecuritySettings | Where-Object { $_.ResultPassed -eq $false -and $_.Installed }).Count
        if ($countFailure -gt 0) {
            $Status = "Ineffective" 
            $Findings = "Users are able to change Macro settings to allow execution."
            $ShortFindings = "Users are able to change Macro settings to allow execution."
        }
        else {
            $Status = "Effective"
            $Findings = "Administrators have prevented users from changing Macro settings."
            $ShortFindings = "Administrators have prevented users from changing Macro settings."
        }
        $OfficeInstalledsMacroSecuritySettingsFindings = [ordered]@{
            Status        = $Status
            Findings      = $Findings
            ShortFindings = $ShortFindings
        } 
    }
    else {
        $OfficeInstalledsMacroSecuritySettingsFindings = $ism1489
    }
    # $OfficeInstalledsMacroSecuritySettingsFindings | Out-String


    $artifactsData = @()
    if (!$global:GlobalBoundParameters.ContainsKey('SkipArtifacts')) {
        $fileRSOP = Test-Restrict-Microsoft-Office-Macros-RSOP-Rerport
        # $artifactsData = @{"RSOPReport" = $fileRSOP }
        $artifactsData += $fileRSOP
        # if ($OfficeInstalledsMacroSecuritySettingsFindings.Status -eq "Ineffective") { #@audit probably remove to always capture
        #if ($null -eq $ism1489) { 
        $captures = Test-Restrict-Microsoft-Office-Macros-ScreenShot-TrustCenter
        # $artifactsData["TrustCenterCaptures"] = $captures
        $artifactsData += $captures
        #}
        # }
    }

    # #Test MacroMember and GPOTable
    # $global:MacroTables.GPOTable = Get-Content -LiteralPath "H:\Danyfirex\Proyectos\20240414-PeterN\ACVT\20251013-FlightDeck-Canon\Libraries\tmp_Assets\PolicyTable.txt" | ConvertFrom-Json
    # $global:MacroTables.MacroTable = Get-Content -LiteralPath "H:\Danyfirex\Proyectos\20240414-PeterN\ACVT\20251013-FlightDeck-Canon\Libraries\tmp_Assets\MacroMembers.txt" | ConvertFrom-Json

    # #append
    If ($global:MacroTables.GPOTable -and ($global:MacroTables.GPOTable).Count -gt 0) {
        $artifactsData += (Write-FileAndMoveCAD  -Content ($global:MacroTables.GPOTable  | ConvertTo-Csv -NoTypeInformation) -Type "GroupPolicy" -FileType ".csv" -Description "Group Policy Settings" )
    }

    If ($global:MacroTables.MacroTable -and ($global:MacroTables.MacroTable).Count -gt 0) {
        $artifactsData += (Write-FileAndMoveCAD  -Content ($global:MacroTables.MacroTable  | ConvertTo-Csv -NoTypeInformation) -Type "MacroMembers" -FileType ".csv" -Description "Macro Members" )
    }


    $Source = $global:RestrictMicrosoftOfficeSource

    $resultData = [PSCustomObject]@{
        "ISM-1671"  = $OfficeInstalledsVBAWarningsFindings
        "ISM-1488"  = $OfficeInstalledsBlockContentFromTheInternetFindings
        "ISM-1672"  = $OfficeInstalledsMacroRuntimeScanScopeFindings
        "ISM-1489"  = $OfficeInstalledsMacroSecuritySettingsFindings
        "Source"    = $Source
        "Artifacts" = $artifactsData
    }

    #ML2 properties
    if ($global:GlobalBoundParameters.ContainsKey('ML2')) {
        $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1673" -Value $ism1673
    }

    return $resultData
}

#functions to mange AdBlock
function Send-WS-Message {
    param (
        [System.Net.WebSockets.ClientWebSocket]$WS,
        [System.Threading.CancellationToken]$Context,
        [string]$Message
    )
    $messageBytes = [System.Text.Encoding]::UTF8.GetBytes($Message)
    $buffer = [System.ArraySegment[byte]]::new($messageBytes)
    
    $conn = $WS.SendAsync($buffer, [System.Net.WebSockets.WebSocketMessageType]::Text, [System.Boolean]::TrueString, $Context)
    $timer = [System.Diagnostics.Stopwatch]::StartNew()
    While (!$Conn.IsCompleted) { 
        Start-Sleep -Milliseconds 100 
        if ($timer.Elapsed.TotalMilliseconds -gt 6000) {
            break
        }
    }
}

function Get-WS-Message {
    param (
        [System.Net.WebSockets.ClientWebSocket]$WS,
        [System.Threading.CancellationToken]$Context
    )
    $receivedData = New-Object System.Collections.Generic.List[byte]
    $receiveBuffer = New-Object byte[] 4096 #buffer size as needed
    $receiveBufferSegment = [System.ArraySegment[byte]]::new($receiveBuffer)

    while ($true) {
        $receiveResult = $WS.ReceiveAsync($ReceiveBufferSegment, $Context)
        if ($receiveResult.Result.Count -gt 0) {
            $receivedData.AddRange([byte[]]($ReceiveBufferSegment.Array)[0..($receiveResult.Result.Count - 1)])
        }
        if ($receiveResult.Result.EndOfMessage) {
            break
        }
    }
    
    $receivedMessage = [System.Text.Encoding]::UTF8.GetString($receivedData.ToArray())
    return $receivedMessage
}

function Send-Broswer-CDP {
    [CmdletBinding()]
    param (
        [System.Net.WebSockets.ClientWebSocket]$WS,
        [System.Threading.CancellationToken]$Context,
        [string]$Message
    )
    $id = ($Message | ConvertFrom-Json).id
    Send-WS-Message -WS $WS -Context $Context -Message $Message
    # Write-Host  "Sent: $Message" -BackgroundColor Magenta

    $result = ""
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    while (!$result.Contains("""id"":$id")) {
        $result = Get-WS-Message -WS $WS -Context $Context
        Write-Verbose "WS: $($result -replace '(?<=(.{200})).+')..."
        # Write-Host  "OTHER Received: $result" -BackgroundColor DarkYellow
        if ($sw.Elapsed.TotalMilliseconds -gt 5000) {
            $result = "{""id"":$id,""result"":""Error: timeout""}"
            break
        }
    }
    # if ($result.Contains("""id"":$id")) {
    #     Write-Host  "Received: $result" -BackgroundColor Blue
    # }
    return $result
}


function CloneDefaultProfileWithExtensions {
    [CmdletBinding()]
    param (
        [string]$PathDefaultProfile,
        [string]$PathCloneProfile,
        [switch]$NoOvewrite
    )

    #remove PathCloneProfile if exist
    try {
        if (!$NoOvewrite.IsPresent) {
            [System.IO.Directory]::Delete($PathCloneProfile, $true)
        }
    }
    catch {
    }


    $exclude = @("Default") #skip default folder to skip cache and code cache later
    $folders = Get-ChildItem -Path $PathDefaultProfile | Where-Object { ($_.PSIsContainer) -and ($exclude -notcontains $_.Name) }
    
    foreach ($f in $folders) { 
        try {
            if ($NoOvewrite.IsPresent -and [System.IO.Directory]::Exists("$PathCloneProfile\$f")) {
                Write-Verbose "Skipping $PathDefaultProfile\$f"
                throw
            }
            Write-Verbose "Copying $PathDefaultProfile\$f to $PathCloneProfile\$f"
            Copy-Item -Path $PathDefaultProfile\$f -Destination $PathCloneProfile\$f -Recurse -Force -ErrorAction Stop
        }
        catch {
        }
        
    } 
    $exclude = @("Cache", "Code Cache", "Service Worker")
    $folders = Get-ChildItem -Path "$PathDefaultProfile\Default" | Where-Object { ($_.PSIsContainer) -and ($exclude -notcontains $_.Name) }
    
    foreach ($f in $folders) { 
        try {
            if ($NoOvewrite.IsPresent -and [System.IO.Directory]::Exists("$PathCloneProfile\Default\$f")) {
                Write-Verbose "Skipping $PathDefaultProfile\Default\$f"
                throw
            }
            Write-Verbose "Copying $PathDefaultProfile\Default\$f to $PathCloneProfile\Default\$f"
            Copy-Item -Path "$PathDefaultProfile\Default\$f" -Destination "$PathCloneProfile\Default\$f" -Recurse -Force   -ErrorAction Stop
        }
        catch {
        }
        
    } 
}

function GetDefaultLoadExtensionParameter {
    param (
        [string]$PathExtensions
    )
    $extensionsList = @((Get-ChildItem -Path "$PathExtensions" -Filter "manifest.json" -Recurse -ErrorAction SilentlyContinue -Force).DirectoryName)
    $extensions = ""
    if ($extensionsList.Count) {
        # $extensionsList = @($extensionsList | Where-Object { $_ -notcontains "/Temp/" }) #skip extensions in Temp extensions folder
        $extensions = $extensionsList -join ","
        $extensions = "--load-extension=""$extensions"""
    }
    return $extensions
}

function Get-Process-Visible-Windows {
    param (
        [string]$ProcessNameFilter
    )
    
    $sourceVisibleWindows = @"
using System;
using System.Runtime.InteropServices;
public class Win32 {
    [DllImport("user32.dll")]
    public static extern bool EnumWindows(EnumWindowsProc lpEnumFunc, IntPtr lParam);
    [DllImport("user32.dll")]
    public static extern bool IsWindowVisible(IntPtr hWnd);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    public static extern int GetWindowText(IntPtr hWnd, System.Text.StringBuilder lpString, int nMaxCount);
    [DllImport("user32.dll")]
    public static extern int GetWindowLong(IntPtr hWnd, int nIndex);
    public const int GWL_EXSTYLE = -20;
    public const int WS_EX_TOPMOST = 0x00000008;
    public delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);
    [DllImport("user32.dll")]
    public static extern bool SetForegroundWindow(IntPtr hWnd);
    [DllImport("user32.dll")]
    public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
    public const int SW_RESTORE = 9;
    [DllImport("user32.dll")]
    public static extern IntPtr GetWindowThreadProcessId(IntPtr hWnd, out int ProcessId);
}
"@

    if (!$Global:UseSecurE8Utils) {
        try {
            Add-Type -TypeDefinition $sourceVisibleWindows
        }
        catch {
        }
    }


    $windows = [System.Collections.ArrayList]@()
    $callback = [Win32+EnumWindowsProc] {
        param($hWnd, $lParam)
        if ([Win32]::IsWindowVisible($hWnd)) {
            $processID = 0
            $title = New-Object System.Text.StringBuilder 256
            [void][Win32]::GetWindowText($hWnd, $title, $title.Capacity)
            [void][Win32]::GetWindowThreadProcessId($hWnd, [ref]$processID)
            $processName = (Get-Process -Id $processID -ErrorAction SilentlyContinue).Name
            if ($processNameFilter -eq $processName) {
                $obj = [PSCustomObject]@{
                    hWnd        = $hWnd
                    ProcessId   = $processID
                    ProcessName = $processName
                    Title       = $title
                }
                [void]$windows.Add($obj)
            }
        }
        return $true
    }

    [void][Win32]::EnumWindows($callback, [IntPtr]::Zero)

    return $windows

}

function Test-Browser-AdBlocker {
    [CmdletBinding()]
    param (
        [string]$BrowserPath,
        [switch]$IgnoreBrowserInUse,
        [switch]$KillRunningBrowser
    )
    $resultObj = [PSCustomObject]@{
        AdBlock      = ""
        AdHosts      = ""
        AdScreenShot = ""
        Error        = ""
    }

    if ([string]::IsNullOrEmpty($BrowserPath) -or ![System.IO.File]::Exists($BrowserPath)) {
        $resultObj.Error = "browser not found"
        return $resultObj
    }

    $processName = [System.IO.Path]::GetFileName($BrowserPath)

    $KillHiddenWindows = $false
    $processVisibleWindows = Get-Process-Visible-Windows -ProcessNameFilter $processName.replace(".exe", "")
    if ($processVisibleWindows.Count -eq 0) {
        Write-VerboseInfo -InputObject "No visible windows found for $processName Trying to kill hidden windows" -BackgroundColor DarkBlue
        $KillHiddenWindows = $true
    }

    #kill any running browser instance
    if ($KillRunningBrowser.IsPresent -or $KillHiddenWindows) {
        $timer = [System.Diagnostics.Stopwatch]::StartNew()
        $timer.Start()
        while ($true) {
            foreach ($process in Get-Process -Name $processName.replace(".exe", "") -ErrorAction SilentlyContinue) {
                try {
                    Stop-Process -Force -Id $process.Id -ErrorAction SilentlyContinue
                }
                catch {
                }
            }
            Start-Sleep -Seconds 1
            if ($null -eq (Get-Process -Name $processName.replace(".exe", "") -ErrorAction SilentlyContinue)) {
                Write-VerboseInfo -InputObject "Killed $processName" -BackgroundColor Yellow
                break
            }
            if ($timer.Elapsed.TotalSeconds -gt 5) {
                Write-VerboseInfo -InputObject "Timeout waiting for $processName to stop" -BackgroundColor Blue
                break
            }
        }
    }


    #ignore if is already running to avoid interrupting the user
    if ($IgnoreBrowserInUse.IsPresent -and ($null -ne (Get-Process -Name $processName.replace(".exe", "") -ErrorAction SilentlyContinue))) {
        if ((Get-Process -Name $processName.replace(".exe", "") -ErrorAction SilentlyContinue)) {
            Write-VerboseInfo -InputObject "$processName is running and will be ignored (-IgnoreBrowserInUse)" -BackgroundColor DarkBlue
        }
        $resultObj = [PSCustomObject]@{
            AdBlock      = ""
            AdHosts      = ""
            AdScreenShot = ""
            Error        = "Not Assessed"
        }
        return $resultObj
    }



    if ((Get-Process -Name $processName.replace(".exe", "") -ErrorAction SilentlyContinue)) {
        Write-VerboseInfo -InputObject "$processName is running" -BackgroundColor DarkBlue
    }
    else {
        Write-VerboseInfo -InputObject "$processName is not running" -BackgroundColor DarkBlue
    }


    function CanWriteOnDirectory {
        param (
            [string]$FilePath
        )
        try {
            [System.IO.File]::OpenWrite($FilePath).Close()
            try {
                [System.IO.File]::Delete($FilePath)
            }
            catch {
            }
            return $true
        }
        catch {
            return $false
        }
    
    }
    
    $tempDir = "$Global:TempPathRoot"
    if (!(CanWriteOnDirectory -FilePath "$tempDir\$((Get-Random -Minimum 1000 -Maximum 10000).ToString()).txt")) {
        $tempDir = $Global:ScriptPathRoot
    }
    #use temp image
    $imageAdScreenShot = "$tempDir\$(New-Guid)-AdBlock-$([System.IO.Path]::GetFileNameWithoutExtension($BrowserPath)).jpg"
    try {
        [System.IO.File]::Delete($imageAdScreenShot)
    }
    catch {
    }

    $profilePath = ""
    switch ($processName) {
        "chrome.exe" { 
            $profilePath = "$env:LOCALAPPDATA\Google\Chrome\User Data"
        }
        "firefox.exe" { 
            $profilePath = "$env:APPDATA\Mozilla\Firefox\Profiles"
        }
        "msedge.exe" { 
            $profilePath = "$env:LOCALAPPDATA\Microsoft\Edge\User Data"
        }
        "brave.exe" { 
            $profilePath = "$env:LOCALAPPDATA\BraveSoftware\Brave-Browser\User Data"
        }
        Default {}
    }
    
    $uniqueGUID = (New-Guid).Guid
    $site = "https://secure8audit.com.au/adblock-test/?key=$uniqueGUID"
    $siteResult = "https://secure8audit.com.au/?get_adblock_result=$uniqueGUID "

    $arguments = @("--enable-logging", "--log-level=3",
        "$site", "--hide-scrollbars", #"--ignore-certificate-errors",
        "--user-data-dir=""$profilePath""" , #"--profile-directory=default" , 
        "--no-default-browser-check",
        "--no-service-autorun", "--no-first-run", "--no-pings",
        "--disable-breakpad", "--disable-component-update",
        "--disable-background-timer-throttling",
        "--disable-backgrounding-occluded-windows",
        "--disable-renderer-backgrounding",
        "--disable-background-networking",
        "--disable-dev-shm-usage",
        "--start-maximized"
    )
    
    #if the browser is already running we can not use headless mode
    if ($null -eq (Get-Process -Name $processName.replace(".exe", "") -ErrorAction SilentlyContinue)) {
        Write-VerboseInfo -InputObject "Starting $processName in headless mode because $processName is not running" -BackgroundColor DarkBlue
        $arguments += "--headless=new", "--disable-gpu"
    }

    if ($processName -eq "brave.exe") {
        #@audit brave seems to fail due to previous open tabs
        $arguments += "--incognito"
    }

    $StartInfo = [System.Diagnostics.ProcessStartInfo]::New()
    $StartInfo.FileName = $BrowserPath
    $StartInfo.Arguments = ($arguments -join " ")
    $StartInfo.WindowStyle = "Hidden"
    $StartInfo.CreateNoWindow = $true
    $StartInfo.UseShellExecute = $false
    $StartInfo.RedirectStandardOutput = $true
    $StartInfo.RedirectStandardError = $true
    $process = [System.Diagnostics.Process]::New()
    $process.StartInfo = $StartInfo
    $process.Start() | Out-Null
    $processId = $process.Id
    Write-VerboseInfo -InputObject "$processName ProcessID: $processId"  -ForegroundColor Yellow
    Start-Sleep -Seconds 15


    $content = ""
    $request = $null
    $downloaded = $false
    $timer = [System.Diagnostics.Stopwatch]::StartNew()
    $timer.Start()

    while (!$downloaded) {
        Start-Sleep -Seconds 3
        if ($timer.Elapsed.TotalSeconds -gt 30) {
            break
        }
        try {
            Write-VerboseInfo -InputObject "Try Getting Download Result: $siteResult" -ForegroundColor Yellow
            $request = Invoke-WebRequest -UseBasicParsing -Uri "$siteResult" `
                -UserAgent "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/137.0.0.0 Safari/537.36"  `
                -Headers @{
                "Accept"                    = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
                "Accept-Language"           = "es-ES,es;q=0.8,en-US;q=0.5,en;q=0.3"
                "Accept-Encoding"           = "gzip, deflate"
                "Upgrade-Insecure-Requests" = "1"
                "Sec-Fetch-Dest"            = "document"
                "Sec-Fetch-Mode"            = "navigate"
                "Sec-Fetch-Site"            = "none"
                "Sec-Fetch-User"            = "?1"
                "Priority"                  = "u=0, i"
            }
        
            $content = $request.Content
            $adObj = $($content | ConvertFrom-Json -ErrorAction Stop)
            $results = $adObj.results
            $resultObj.AdBlock = [ordered]@{
                Total      = $results.total
                Blocked    = $results.blocked
                NotBlocked = $results.notblocked
            }
            $resultObj.AdHosts = $results.hosts

            Write-VerboseInfo -InputObject "Total: $($results.total) - Blocked: $($results.blocked) - NotBlocked: $($results.notblocked)" -ForegroundColor Green
            $base64Image = $adObj.screenshot_base64
            if ($base64Image) {
                $base64Image = $base64Image.Substring($base64Image.IndexOf(',') + 1)
                $imageBytes = [System.Convert]::FromBase64String($base64Image)
                [System.IO.File]::WriteAllBytes($imageAdScreenShot, $imageBytes)
                Write-VerboseInfo -InputObject "Screenshot saved to: $imageAdScreenShot" -ForegroundColor Green
                $resultObj.AdScreenShot = $imageAdScreenShot
            }
            else {
            }
            $downloaded = $true
        }
        catch {
            # Write-VerboseInfo -InputObject "$($_.Exception.Message)" -ForegroundColor Red
        }
        Write-VerboseInfo -InputObject "Waiting for result... ($($timer.Elapsed.TotalSeconds) seconds)" -BackgroundColor Yellow
    }

    if (![System.IO.File]::Exists($imageAdScreenShot)) {
        $resultObj.Error = "Failed to get AdBlock result"
    }

    try {
        if (Get-Process -ID $processId -ErrorAction SilentlyContinue) {
            Write-Verbose "ProcessID: $processId Trying to kill" 
            Stop-Process -ID $processId -Force -ErrorAction SilentlyContinue
            Start-Sleep -Milliseconds 500
        }  
    }
    catch {
    }

    #try remove crashed exit type from Preferences file
    $preferecesFilePath = "$profilePath\Default\Preferences"
    if ([System.IO.File]::Exists($preferecesFilePath)) {
        $preferecesData = ""
        try {
            $preferecesData = [System.IO.File]::ReadAllText($preferecesFilePath)
        }
        catch {
        }
        if (![string]::IsNullOrEmpty($preferecesData)) {
            $preferecesData = $preferecesData.Replace('"exit_type":"Crashed"', '"exit_type":"Normal"')
            try {
                [System.IO.File]::WriteAllText($preferecesFilePath, $preferecesData)  
            }
            catch {
            }
        }
    }

    return $resultObj
}

Function Test-WebBrowser-DoNotProcessWebAdvertisementsFromTheInternet-Artifact {
    [CmdletBinding()]
    param (
    )

    
    $result = @(foreach ($browser in (Get-BrowsersInstalled)) {
            Write-VerboseInfo -InputObject "Testing Browser AdBlocker: $($browser.DisplayName)" -BackgroundColor DarkCyan
            $result = Test-Browser-AdBlocker -BrowserPath $browser.ExecutablePath -IgnoreBrowserInUse #-KillRunningBrowser
        
            # (Write-FileAndMoveCAD  -Content ($Results | ConvertTo-Json -Compress) -Type "ACVTReport" -FileType ".json" -Description "Application Control Report" )
            $objResult = @()
            if ([System.IO.File]::Exists($result.AdScreenShot)) {
                $objResult += Write-FileAndMoveCAD -Content ([IO.File]::ReadAllBytes($result.AdScreenShot))  -Type "ADBlockerSite" -SubType "AdScreenShot" -FileType ".jpg" -Browser $browser.DisplayName -Description "Ad Blocker Screenshot for $($browser.DisplayName)" -Bytes
                try {
                    [System.IO.File]::Delete($result.AdScreenShot)
                }
                catch {
                }

                if ($result.AdHosts) {
                    try {
                        $objResult += Write-FileAndMoveCAD -Content ($result.AdHosts | ConvertTo-Json -Depth 20) -Type "ADBlockerSite" -SubType "AdBlockHosts" -FileType ".txt" -Browser $browser.DisplayName -Description "Ad Blocker Hosts for $($browser.DisplayName)"
                    }
                    catch {
                    }
                }

                if ($result.AdBlock) {
                    $objResult += Get-Artifacts-Object -Type "ADBlockerSite" -SubType "AdBlockSummary" -FileType "" -Browser $browser.DisplayName -AdBlockedCount $result.AdBlock.blocked -AdNotBlockedCount $result.AdBlock.notblocked -AdTotalCount $result.AdBlock.total -Description "Ad Blocker Summary for $($browser.DisplayName)"
                }

                $objResult
            }
            else { 
                $objResult += Get-Artifacts-Object -ErrorDescription $result.Error  -Type "ADBlockerSite" -SubType "AdScreenShot" -FileType ".jpg" -Browser $browser.DisplayName -Description "Error - Creating Artifacts File for $($browser.DisplayName)"
                $objResult
            }
        })
    return $result
}


# Patch operating systems functions
function Get-Microsoft-Security-Response-Center-Data {
    [CmdletBinding()]
    param (
        [switch]$NoCritical
    )

    if ($global:IsOfflineMode) {
        $dataRows = $global:LocalCacheData.MSRCData
        return $dataRows
    }


    if (CheckISMIsAffectedByURLConnection -ISM "ISM-1701") { return }

    $skipCount = 0
    $startDate = (Get-Date).AddDays(-180).ToString('yyyy-MM-dd')
    $finishDate = (Get-Date).ToString('yyyy-MM-dd')
    $urlBase = "https://api.msrc.microsoft.com/sug/v2.0/en-US/affectedProduct?%24orderBy=releaseDate+desc&%24filter=productFamilyId+in+%28%27100000010%27%29+and+severityId+in+%28%27100000000%27%29+and+%28releaseDate+gt+{0}T00%3A00%3A00%2B10%3A00%29and+%28releaseDate+lt+{1}T23%3A59%3A59%2B11%3A00%29&%24skip={2}"
    if ($NoCritical) {
        $startDate = (Get-Date).AddDays(-60).ToString('yyyy-MM-dd') #probably not needed to get -180 days so check only 60 days
        $urlBase = "https://api.msrc.microsoft.com/sug/v2.0/en-US/affectedProduct?%24orderBy=releaseDate+desc&%24filter=productFamilyId+in+%28%27100000010%27%29+and+severityId+in+%28%27100000000%27%2C+%27100000001%27%2C+%27100000002%27%2C+%27100000003%27%29+and+%28releaseDate+gt+{0}T00%3A00%3A00%2B10%3A00%29and+%28releaseDate+lt+{1}T23%3A59%3A59%2B11%3A00%29&%24skip={2}"
    }
    $dataRows = @()
    do {
        
        try {
            $uri = ($urlBase -f $startDate, $finishDate, $skipCount)
            Write-Verbose $uri
            $data = Invoke-WebRequest $uri `
                -Method 'GET' `
                -ContentType 'application/json; charset=utf-8' `
                -Headers @{'Content-Type' = 'application/json; charset=utf-8'; 'Accept-Encoding' = 'gzip, deflate, br' } `
                -UseBasicParsing `
                -Erroraction Stop
        }
        catch {
            Write-Error $_
            break
        }
        $object = ConvertFrom-Json $data.content
        $dataRows += $object.value | Select-Object initialReleaseDate, product, @{Name = 'kbArticles'; Expression = { $_.kbArticles.ArticleName } }, baseScore 
        $skipCount += 500
    } while (
        $dataRows.count -ne $object."@odata.count"
    )
    return $dataRows
}



function Get-OSInstalledPatches {
    [CmdletBinding()]
    param (
    )
    $updateSummary = Get-WinEvent -FilterHashtable @{
        LogName      = 'System'
        ProviderName = 'Microsoft-Windows-WindowsUpdateClient'
        Id           = 19
    } | Where-Object {
        ($_.Message) -match "\(KB\d+\)" -and ($_.Message -notmatch "Malicious|Paquete|Herramienta")
    } | Select-Object -First 50 | Foreach-Object { #TODO get 50 instead 10
        # $title = $_.Message.Substring(78)
        $KB = [regex]::Match($_.Message, "KB\d+").Value
        $installDate = $_.TimeCreated
        [PSCustomObject]@{
            HotFixKBID  = $KB
            HotFixID    = $KB.Replace("KB", "")
            InstalledOn = $installDate
            Type        = "Get-WinEvent" 
        }
    } 
    return $updateSummary
}
function Get-OSInstalledPatches_ {
    param (
    )
    $installedQFE = @()
    $updatesQFE = (Get-CimInstance Win32_QuickFixEngineering | Sort-Object [Date]InstalledOn -Descending -ErrorAction Stop)
    $installedQFE = @(foreach ($update in $updatesQFE) {
            try {
                $dateOn = [datetime]$update.InstalledOn
            }
            catch {
                continue
            }
            [PSCustomObject]@{
                HotFixKBID  = $update.HotFixID 
                HotFixID    = $update.HotFixID -replace 'KB', ''
                InstalledOn = $dateOn
                Type        = "QFE"
            }
        })
    
    $installedWUA = @()
    $session = New-Object -ComObject "Microsoft.Update.Session"
    
    try {
        $searcher = $session.CreateUpdateSearcher()
        $historyCount = $searcher.GetTotalHistoryCount()
        $updateHistory = $searcher.QueryHistory(0, $historyCount)
    }
    catch {
    }
    
            
    $updatesWUA = $updateHistory | Where-Object { $_.Title -match "KB[0-9]" } | Sort-Object Date -Descending


    $installedWUA = @(foreach ($update in $updatesWUA ) {
            try {
                $dateOn = [datetime]$update.Date
            }
            catch {
                continue
            }
            [PSCustomObject]@{
                HotFixKBID  = ([regex]::match($update.Title, '(KB[0-9]{6,7})').value) 
                HotFixID    = ([regex]::match($update.Title, '(KB[0-9]{6,7})').value) -replace 'KB', ''
                InstalledOn = $dateOn
                Type        = "WUA"
            }
        })

    return $installedQFE + $installedWUA

}

function Get-ProductPattern {
    param ()

    # Initialize variables
    $ProductNamePattern = ""
    $osarch = ""

    # Get Windows details
    try {
        $ProductNamePattern = (Get-CimInstance Win32_OperatingSystem).Caption
    }
    catch {
    }

    # Get OS architecture
    try {
        $osarch = (Get-CimInstance Win32_OperatingSystem).OSArchitecture
    }
    catch {
    }

    # Normalize OS architecture
    if ($osarch -match "64") { 
        $osarch = "x64" 
    }
    elseif ($osarch -match "32") { 
        $osarch = "32-" 
    }
    else { 
        $osarch = "" 
    }

    # Determine product name pattern based on Windows version
    if ($ProductNamePattern -match "Windows 10") {
        $win10_version = ((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name ReleaseID -ErrorAction Stop).ReleaseID)
        if ($win10_version -ge 2009) {
            $win10_version = ((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name DisplayVersion -ErrorAction Stop).DisplayVersion)
        }
        $win10_version = $win10_version.Substring(0, 3)
        $ProductNamePattern = "Windows 10.*$win10_version.*$osarch"
    }
    elseif ($ProductNamePattern -match "Windows 11") {
        $win11_version = ((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name ReleaseID -ErrorAction Stop).ReleaseID)
        if ($win11_version -ge 2009) {
            $win11_version = ((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name DisplayVersion -ErrorAction Stop).DisplayVersion)
        }
        $win11_version = $win11_version.Substring(0, 3)
        $ProductNamePattern = "Windows 11.*$win11_version.*$osarch"
    }
    elseif ($ProductNamePattern -match "Windows Server") {
        $winserver_version = ((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name ProductName -ErrorAction Stop).ProductName)
        $winserver_version = $winserver_version.Substring(0, $winserver_version.LastIndexOf(' '))
        $ProductNamePattern = "$winserver_version"
    }
    else {
        $ProductNamePattern = "$ProductNamePattern.*$osarch"
    }

    # Return the product name pattern
    return $ProductNamePattern
}

#ISM-1701
function Test-Patch-Operating-Systems-Daily-Vulnerability-Scan {

    Write-VerboseInfo -Title "Test-M1-Patch-Operating-Systems - ISM-1701"

    $Status = "Not Applicable"
    $Findings = ""
    $ShortFindings = "The control does not apply to this device."

    Write-VerboseInfo "InternetFacing: $($global:GlobalBoundParameters.ContainsKey('InternetFacing'))" -BackgroundColor DarkBlue
    Write-VerboseInfo "Server: $($global:GlobalBoundParameters.ContainsKey('Server'))" -BackgroundColor DarkBlue

    
    if (($global:GlobalBoundParameters.ContainsKey('InternetFacing') -eq $false) -or ($global:GlobalBoundParameters.ContainsKey('Server') -eq $false)) {
    
        if ($global:GlobalBoundParameters.ContainsKey('InternetFacing') -eq $false) {
            $Status = "Not Applicable"
            $ShortFindings = "The control does not apply to this device."
        }
        else {
            $Status = "Not Assessed"
            $ShortFindings = "Due to technical limitations, this control is not assessed."
        }

        return [ordered]@{
            Status        = $Status
            Findings      = $Findings
            ShortFindings = $ShortFindings
        }

    }


    if (CheckISMIsAffectedByURLConnection -ISM "ISM-1701") {
        return [ordered]@{
            Status        = "Not Assessed"
            Findings      = "Due to technical limitations, this control is not assessed."
            ShortFindings = "Due to technical limitations, this control is not assessed. See Limitations sections for further details."
        }
    }
    
    $services = @(Get-VulScanner) + @(Get-Service -Name("QualysAgent", "CSFalconService", "Tenable Nessus", "Sense")   -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq "Running" -and $_.StartType -eq "Automatic" })
    Write-VerboseInfo -InputObject "$($services  | Out-String)"
    $services = $services | Select-Object -First 1

    if ($services) {
        $Status = "Effective"
        $ShortFindings = "A vulnerability scanner is present and all sites scan within the required frequency of at least daily."

        if ($services.Name -eq "InsightVM") {
            $sites = ($(try { (Import-Csv -Path "$global:ScriptPathRoot\$($services.Name)_Sites.csv") }catch {}))
            $sites = $sites | Where-Object { [int]($_.dayslastScan) -gt 1 } 
            Write-VerboseInfo -InputObject "$($sites |Format-Table | Out-String)" -BackgroundColor DarkBlue
            if ($sites) {
                $Status = "Ineffective"
                $ShortFindings = "A vulnerability scanner is present however the following sites are outside the daily scanning frequency:`r`n$(($sites | ForEach-Object { "$($_.Name) ($($_.dayslastScan)) days"}) -join "`r`n")"  
            }
            else {
                $Status = "Effective"
                $ShortFindings = "A vulnerability scanner is present and all sites scan within the required frequency of at least daily."
            }
        }
    
    }
    else {
        $Status = "Ineffective"
        $ShortFindings = "No vulnerability scanner is present."
    }


    return [ordered]@{
        Status        = $Status
        Findings      = $Findings
        ShortFindings = $ShortFindings
    }
}


#ISM-1702
function Test-Patch-Operating-Systems-Fortnightly-Vulnerability-Scan {

    Write-VerboseInfo -Title "Test-M1-Patch-Operating-Systems - ISM-1702"
    $Status = "Not Applicable"
    $Findings = ""
    $ShortFindings = "The control does not apply to this device."

    Write-VerboseInfo "InternetFacing: $($global:GlobalBoundParameters.ContainsKey('InternetFacing'))" -BackgroundColor DarkBlue
    Write-VerboseInfo "Server: $($global:GlobalBoundParameters.ContainsKey('Server'))" -BackgroundColor DarkBlue
    Write-VerboseInfo "Workstation: $($global:GlobalBoundParameters.ContainsKey('Workstation'))" -BackgroundColor DarkBlue

    
    if (($global:GlobalBoundParameters.ContainsKey('InternetFacing') -eq $true)) {
        return [ordered]@{
            Status        = $Status
            Findings      = $Findings
            ShortFindings = $ShortFindings
        }
    }

    if (($global:GlobalBoundParameters.ContainsKey('Server') -eq $false) -and ($global:GlobalBoundParameters.ContainsKey('Workstation') -eq $false)) {
        
        $Status = "Not Assessed"
        $ShortFindings = "Due to technical limitations, this control is not assessed."
        return [ordered]@{
            Status        = $Status
            Findings      = $Findings
            ShortFindings = $ShortFindings
        }
    }

    if (CheckISMIsAffectedByURLConnection -ISM "ISM-1702") {
        return [ordered]@{
            Status        = "Not Assessed"
            Findings      = "Due to technical limitations, this control is not assessed."
            ShortFindings = "Due to technical limitations, this control is not assessed. See Limitations sections for further details."
        }
    }


    $services = @(Get-VulScanner) + @(Get-Service -Name("QualysAgent", "CSFalconService", "Tenable Nessus", "Sense")   -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq "Running" -and $_.StartType -eq "Automatic" })
    Write-VerboseInfo -InputObject "$($services  | Out-String)"
    $services = $services | Select-Object -First 1

    if ($services) {
        $Status = "Effective"
        $ShortFindings = "A vulnerability scanner is present and all sites scan within the required frequency of at least fortnightly."

        if ($services.Name -eq "InsightVM") {
            $sites = ($(try { (Import-Csv -Path "$global:ScriptPathRoot\$($services.Name)_Sites.csv") }catch {}))
            $sites = $sites | Where-Object { [int]($_.dayslastScan) -gt 14 } 
            Write-VerboseInfo -InputObject "$($sites |Format-Table | Out-String)" -BackgroundColor DarkBlue
            if ($sites) {
                $Status = "Ineffective"
                $ShortFindings = "A vulnerability scanner is present however the following sites are outside the fortnightly scanning frequency:`r`n$(($sites | ForEach-Object { "$($_.Name) ($($_.dayslastScan)) days"}) -join "`r`n")"  
            }
            else {
                $ShortFindings = "A vulnerability scanner is present and all sites scan within the required frequency of at least fortnightly."
                $Status = "Effective"
            }
        }
    
    }
    else {
        $Status = "Ineffective"
        $ShortFindings = "No vulnerability scanner is present."
    }
    

    return [ordered]@{
        Status        = $Status
        Findings      = $Findings
        ShortFindings = $ShortFindings
    }
}


#ISM-1877
function Test-Patch-Operating-Systems-48Hours-Vulnerability-Scan {
    param (
        $MSRCData,
        $InstalledPatches,
        $ProductNamePattern
    )
    Write-VerboseInfo -Title "Test-M1-Patch-Operating-Systems - ISM-1877"
    $Status = "Not Applicable"
    $Findings = ""
    $ShortFindings = "The control does not apply to this device."
    if ((($global:GlobalBoundParameters.ContainsKey('InternetFacing')) -and ($global:GlobalBoundParameters.ContainsKey('Server')))) {
        #OK
    }
    else {
        if (!($global:GlobalBoundParameters.ContainsKey('InternetFacing'))) {
            $ShortFindings = "The control does not apply to this device."
        }
        return [ordered]@{
            Status        = $Status
            Findings      = $Findings
            ShortFindings = $ShortFindings
        }
    }

    if (CheckISMIsAffectedByURLConnection -ISM "ISM-1877") {
        return [ordered]@{
            Status        = "Not Assessed"
            Findings      = "Due to technical limitations, this control is not assessed."
            ShortFindings = "Due to technical limitations, this control is not assessed. See Limitations sections for further details."
        }
    }

    #test dany force a HotFixID
    # $InstalledPatches[1] | Out-String
    # $InstalledPatches[1].HotFixID = 5044273
    # $InstalledPatches[1].InstalledOn = [datetime]::ParseExact('2024-11-01', 'yyyy-MM-dd', $null)
    # $InstalledPatches[1] | Out-String

    $notAppliedPatcheswithinTimeFrame = foreach ($patch in $InstalledPatches) {
        $patchMSRC = $MSRCData | Where-Object { ($_.baseScore -ge 8) -and $patch.HotFixID -in $_.kbArticles -and $_.product -match $ProductNamePattern } | Select-Object -Unique -Last 1 #Select-Object -Property initialReleaseDate,product,kbArticles -Unique -Last 1
        if ( $patchMSRC) {
            $patchDate = $patchMSRC.initialReleaseDate
            $installtime = New-TimeSpan -Start $patchDate -End $patch.InstalledOn
            $days = [math]::round($installtime.totaldays, 2)
            #ISM-1877 check if patch was installed within the time frame - 48 hours after HotFix initialReleaseDate release
            if (-not ($days -lt 2)) {
                $patchMSRC
            }
        }
    }

    Write-VerboseInfo -InputObject "Not Applied Patches within TimeFrame" -BackgroundColor DarkBlue
    Write-VerboseInfo -InputObject "$($notAppliedPatcheswithinTimeFrame | Select-Object -First 10 | Out-String)"

    # not applied patches within 48 hours
    $notAppliedPatcheswithinTimeFrame = $notAppliedPatcheswithinTimeFrame | Select-Object -Property initialReleaseDate, product, kbArticles -Unique
    if ($notAppliedPatcheswithinTimeFrame) {
        $Status = "Ineffective"
        $Findings = "The following critical patches were not installed within the time frame - 48 hours: $($notAppliedPatcheswithinTimeFrame.kbArticles -join ', ')."
        $ShortFindings = "Patches were not installed within the time frame - 48 hours on $($env:COMPUTERNAME)."
    }
    else {
        $Status = "Effective"
        $Findings = "All critical patches were installed within the time frame - 48 hours."
        $ShortFindings = "All critical patches were installed within the time frame - 48 hours on $($env:COMPUTERNAME)."
    }

    #[ ] It seems to be we don't need this
    # #find any not installed patches (existing working exploits)
    # $notInstalledPatches = $MSRCData | Where-Object { ($_.baseScore -ge 8) -and $_.kbArticles -notin $InstalledPatches.HotFixID -and $_.product -match $ProductNamePattern }
    # $notInstalledPatches = $notInstalledPatches | Select-Object -Property initialReleaseDate, product, kbArticles -Unique
    # # $notInstalledPatches
        
    # if ($notInstalledPatches) {
    #     $Status = "Ineffective"
    #     $Findings += " The following critical patches are not installed: $($notInstalledPatches.kbArticles -join ', ')."
    # }

    return [ordered]@{
        Status        = $Status
        Findings      = $Findings.Trim()
        ShortFindings = $ShortFindings
    }


}

#ISM-1694
function Test-Patch-Operating-Systems-2Weeks-Vulnerability-Scan {
    param (
        $MSRCData,
        $InstalledPatches,
        $ProductNamePattern
    )
    Write-VerboseInfo -Title "Test-M1-Patch-Operating-Systems - ISM-1694"

    $Status = "Not Applicable"
    $Findings = ""
    $ShortFindings = "The control does not apply to this device."
    if (!(($global:GlobalBoundParameters.ContainsKey('InternetFacing')) -and ($global:GlobalBoundParameters.ContainsKey('Server')))) {
        return [ordered]@{
            Status        = $Status
            Findings      = $Findings
            ShortFindings = $ShortFindings
        }
    }

    if (CheckISMIsAffectedByURLConnection -ISM "ISM-1694") {
        return [ordered]@{
            Status        = "Not Assessed"
            Findings      = "Due to technical limitations, this control is not assessed."
            ShortFindings = "Due to technical limitations, this control is not assessed. See Limitations sections for further details."
        }
    }
    #test dany force a HotFixID
    # $InstalledPatches[1] | Out-String
    # $InstalledPatches[1].HotFixID = 5044273
    # $InstalledPatches[1].InstalledOn = [datetime]::ParseExact('2024-11-01', 'yyyy-MM-dd', $null)
    # $InstalledPatches[1] | Out-String

    $notAppliedPatcheswithinTimeFrame = foreach ($patch in $InstalledPatches) {
        $patchMSRC = $MSRCData | Where-Object { ($_.baseScore -lt 8) -and $patch.HotFixID -in $_.kbArticles -and $_.product -match $ProductNamePattern } | Select-Object -Unique -Last 1 #Select-Object -Property initialReleaseDate,product,kbArticles -Unique -Last 1
        if ($patchMSRC) {
            $patchDate = $patchMSRC.initialReleaseDate
            $installtime = New-TimeSpan -Start $patchDate -End $patch.InstalledOn
            $days = [math]::round($installtime.totaldays, 2)
            #ISM-1694 check if patch was installed within the time frame - two weeks after HotFix initialReleaseDate release
            if (-not ($days -lt 14)) {
                $patchMSRC
            }
        }
    }

    Write-VerboseInfo -InputObject "Not Applied Patches within TimeFrame" -BackgroundColor DarkBlue
    Write-VerboseInfo -InputObject "$($notAppliedPatcheswithinTimeFrame | Select-Object -First 10 | Out-String)"

    # not applied patches within two weeks
    $notAppliedPatcheswithinTimeFrame = $notAppliedPatcheswithinTimeFrame | Select-Object -Property initialReleaseDate, product, kbArticles -Unique
    if ($notAppliedPatcheswithinTimeFrame) {
        $Status = "Ineffective"
        $Findings = "The following patches were not installed within the time frame - two weeks: $($notAppliedPatcheswithinTimeFrame.kbArticles -join ', ')."
        $ShortFindings = "Patches were not installed within the time frame - two weeks on $($env:COMPUTERNAME)."
    }
    else {
        $Status = "Effective"
        $Findings = "All patches were installed within the time frame - two weeks."
        $ShortFindings = "All patches were installed within the time frame - two weeks on $($env:COMPUTERNAME)."
    }

    #[ ] It seems to be we don't need this
    # #find any not installed patches (existing working exploits)
    # $notInstalledPatches = $MSRCData | Where-Object {($_.baseScore -lt 8) -and $_.kbArticles -notin $InstalledPatches.HotFixID -and $_.product -match $ProductNamePattern }
    # $notInstalledPatches = $notInstalledPatches | Select-Object -Property initialReleaseDate, product, kbArticles -Unique
    # # $notInstalledPatches
        
    # if ($notInstalledPatches) { #[ ] Probably not Needed ask about
    #     $Status = "Ineffective"
    #     $Findings += " The following patches are not installed: $($notInstalledPatches.kbArticles -join ', ')."
    # }

    return [ordered]@{
        Status        = $Status
        Findings      = $Findings.Trim()
        ShortFindings = $ShortFindings
    }


}

#ISM-1695
function Test-Patch-Operating-Systems-1Month-Vulnerability-Scan {
    param (
        $MSRCData,
        $InstalledPatches,
        $ProductNamePattern
    )
    Write-VerboseInfo -Title "Test-M1-Patch-Operating-Systems - ISM-1695"

    $Status = "Not Applicable"
    $Findings = ""
    $ShortFindings = "The control does not apply to this device."
    if (!((!$global:GlobalBoundParameters.ContainsKey('InternetFacing')) -and ($global:GlobalBoundParameters.ContainsKey('Server') -or $global:GlobalBoundParameters.ContainsKey('Workstation')))) {
        return [ordered]@{
            Status        = $Status
            Findings      = $Findings
            ShortFindings = $ShortFindings
        }
    }

    if (CheckISMIsAffectedByURLConnection -ISM "ISM-1695") {
        return [ordered]@{
            Status        = "Not Assessed"
            Findings      = "Due to technical limitations, this control is not assessed."
            ShortFindings = "Due to technical limitations, this control is not assessed. See Limitations sections for further details."
        }
    }
    #test dany force a HotFixID
    # $InstalledPatches[1] | Out-String
    # $InstalledPatches[1].HotFixID = 5044273
    # $InstalledPatches[1].InstalledOn = [datetime]::ParseExact('2024-11-01', 'yyyy-MM-dd', $null)
    # $InstalledPatches[1] | Out-String

    $notAppliedPatcheswithinTimeFrame = foreach ($patch in $InstalledPatches) {
        $patchMSRC = $MSRCData | Where-Object { $patch.HotFixID -in $_.kbArticles -and $_.product -match $ProductNamePattern } | Select-Object -Unique -Last 1 #Select-Object -Property initialReleaseDate,product,kbArticles -Unique -Last 1
        if ( $patchMSRC) {
            $patchDate = $patchMSRC.initialReleaseDate
            $installtime = New-TimeSpan -Start $patchDate -End $patch.InstalledOn
            $days = [math]::round($installtime.totaldays, 2)
            #ISM-1695 check if patch was installed within the time frame - two weeks after HotFix initialReleaseDate release
            if (-not ($days -lt 30)) {
                $patchMSRC
            }
        }
    }

    Write-VerboseInfo -InputObject "Not Applied Patches within TimeFrame" -BackgroundColor DarkBlue
    Write-VerboseInfo -InputObject "$($notAppliedPatcheswithinTimeFrame | Select-Object -First 10 | Out-String)"

    # not applied patches within 1 month
    $notAppliedPatcheswithinTimeFrame = $notAppliedPatcheswithinTimeFrame | Select-Object -Property initialReleaseDate, product, kbArticles -Unique
    if ($notAppliedPatcheswithinTimeFrame) {
        $Status = "Ineffective"
        $Findings = "The following patches were not installed within the time frame - 1 month: $($notAppliedPatcheswithinTimeFrame.kbArticles -join ', ')."
        $ShortFindings = "Patches were not installed within the time frame - 1 month on $($env:COMPUTERNAME)."
    }
    else {
        $Status = "Effective"
        $Findings = "All patches were installed within the time frame - 1 month."
        $ShortFindings = "All patches were installed within the time frame - 1 month on $($env:COMPUTERNAME)."
    }


    $services = @(Get-VulScanner) + @(Get-Service -Name("QualysAgent", "CSFalconService", "Tenable Nessus", "Sense")   -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq "Running" -and $_.StartType -eq "Automatic" })
    Write-VerboseInfo -InputObject "$($services | Out-String)"
    $services = $services | Select-Object -First 1


    #get this from metadata.txt
    $MultiplierCritical = 5
    $MultiplierSevere = 5
    $MultiplierModerate = 5
    $deviceCount = 10
    if ($services) {
        if ($services.Name -eq "InsightVM") {
            $vulneravilities = ($(try { (Import-Csv -Path "$global:ScriptPathRoot\$($services.Name)_Sites.csv") }catch {}))
            $vulneravilitiesCount = ($vulneravilities | Where-Object { ($_.critical -ge ($MultiplierCritical * $deviceCount)) -and ($_.severe -ge ($MultiplierSevere * $deviceCount)) -and ($_.moderate -ge ($MultiplierModerate * $deviceCount)) } | Measure-Object).Count
            $countDevices = ($(try { (Import-Csv -Path "$global:ScriptPathRoot\$($services.Name)_Assets.csv") }catch {}) | Measure-Object).Count
            $ShortFindings = "$($services.DisplayName) has found many vulnerabilities in the following sites:`r`n$(@($vulneravilities| ForEach-Object {"$($_.Name) - critical ($($_.critical)), severe ($($_.severe)), moderate ($($_.moderate)) "}) -join "`r`n")"
            if ($vulneravilitiesCount) {
                $Status = "Ineffective"
                $ShortFindings += "`nThis is considered high for an organisation with $countDevices  devices." 
            }
            else {
                $Status = "Effective"
                $ShortFindings += "`nThis is considered low for an organisation with $countDevices devices."
            }
        }
    }
    else {
        # $Status = "Ineffective"
        # $Findings = "No vulnerability scanner was found to be monitoring this device."
    }


    #[ ] It seems to be we don't need this
    # #find any not installed patches (existing working exploits)
    # $notInstalledPatches = $MSRCData | Where-Object { $_.kbArticles -notin $InstalledPatches.HotFixID -and $_.product -match $ProductNamePattern }
    # $notInstalledPatches = $notInstalledPatches | Select-Object -Property initialReleaseDate, product, kbArticles -Unique
    # # $notInstalledPatches
        
    # if ($notInstalledPatches) {
    #     $Status = "Ineffective"
    #     $Findings += " The following patches are not installed: $($notInstalledPatches.kbArticles -join ', ')."
    # }

    return [ordered]@{
        Status        = $Status
        Findings      = $Findings.Trim()
        ShortFindings = $ShortFindings
    }


}

#ISM-1501
function Test-Patch-Operating-Systems-OS-Is-Within-Support {
    [CmdletBinding()]
    param()
    Write-VerboseInfo -Title "Test-M1-Patch-Operating-Systems - ISM-1501"

    $currentBuild = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name CurrentBuild).CurrentBuild
    $productName = (Get-CimInstance Win32_OperatingSystem).Caption
    $displayVersion = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name DisplayVersion).DisplayVersion
    
    $IsESU = $false
    try {
        $IsESU = (Get-WMIObject -Query 'SELECT Name FROM SoftwareLicensingProduct WHERE LicenseStatus = 1').Name -match "ESU"
    }
    catch {
    }
    Write-VerboseInfo -InputObject "Is ESU: $IsESU"
    Write-VerboseInfo -InputObject "Build: $currentBuild"
    Write-VerboseInfo -InputObject "productName: $productName"
    Write-VerboseInfo -InputObject "DisplayVersion: $displayVersion"
    
    
    
    $Status = "" 
    $Findings = ""
    $ShortFindings = "See table above for further results."
    $dateEndSupport = "N/A"

    $OSTableWindows10 = @(
        # Windows 10
        # check if ESU in LTSC
        # Enterprise LTSC,IoT Enterprise LTSC 
        @(10240, "1507", "End of servicing", "2025-10-14", ""),
        # Enterprise LTSC,IoT Enterprise LTSC 
        @(14393, "1607", "End of servicing", "2026-10-13", ""),
        # Enterprise LTSC,IoT Enterprise LTSC 
        @(17763, "1809", "End of servicing", "2029-01-09", ""),
        # Enterprise LTSC,IoT Enterprise LTSC 
        @(17763, "1809", "End of servicing", "2029-01-09", ""),
        # Enterprise LTSC,IoT Enterprise LTSC 
        #Mainstream  2027-01-12  
        @(19044, "21H2", "End of servicing", "2027-01-12", "Windows 10 Enterprise"),
        #Extended support 2032-01-13
        @(19044, "21H2", "End of servicing", "2032-01-13", "Windows 10 IoT Enterprise"),
        # Home,Pro,Pro Education,Pro for Workstations,Education,Enterprise,IoT Enterprise
        @(19045, "22H2", "2025-10-14", "", "")
    )


    $OSTableWindows11 = @(
        #Windows 11
        # Education,Enterprise,IoT Enterprise 2024-10-08
        # others 2023-10-10
        @(22000, "21H2", "2023-10-10", "2024-10-08", "Windows 11 Education|Windows 11 Enterprise|Windows 11 IoT Enterprise"),
        # Education,Enterprise,IoT Enterprise 2025-10-14
        # others 2024-10-08
        @(22621, "22H2", "2024-10-08", "2025-10-14", "Windows 11 Education|Windows 11 Enterprise|Windows 11 IoT Enterprise"),
        # Education,Enterprise,IoT Enterprise 2026-11-10
        # others 2025-11-11
        @(22631, "23H2", "2025-11-11", "2026-11-10", "Windows 11 Education|Windows 11 Enterprise|Windows 11 IoT Enterprise")
    )

    $OSTableWindows10 = $OSTableWindows10 | ForEach-Object {
        [PSCustomObject]@{
            Build                       = $_[0]
            Version                     = $_[1]
            EndOfSupport                = $_[2]
            EndOfSupportExtendedSupport = $_[3]
            MatchProductName            = $_[4]
        }
    }

    $OSTableWindows11 = $OSTableWindows11 | ForEach-Object {
        [PSCustomObject]@{
            Build            = $_[0]
            Version          = $_[1]
            EndOfSupport     = $_[2]
            EndOfSupport2    = $_[3] #use when MatchProductName
            MatchProductName = $_[4]
        }
    }


    $OSTableWindows10 = $OSTableWindows10 | Sort-Object { $_.Build }
    if ($PSBoundParameters.ContainsKey('Verbose') -and $PSBoundParameters.Verbose.IsPresent) {
        Write-Host ($OSTableWindows10 | Format-Table | Out-String) -ForegroundColor DarkYellow
    }  


    $OSTableWindows11 = $OSTableWindows11 | Sort-Object { $_.Build }
    if ($PSBoundParameters.ContainsKey('Verbose') -and $PSBoundParameters.Verbose.IsPresent) {
        Write-Host ($OSTableWindows11 | Format-Table | Out-String) -ForegroundColor DarkYellow
    }  
    
    
    switch ($productName) {
        { $_ -match "Windows 11" } {
            $typeOS = "Windows 11" 
            break
        }  
    
        { $_ -match "Windows 10" } {
            $typeOS = "Windows 10"
            break
        }
    
        { $_ -match "Windows 8" } {
            $typeOS = "Windows 8"
            break
        }
        { $_ -match "Windows 8.1" } {
            $typeOS = "Windows 8.1"
            break
        }
    
        { $_ -match "Windows 7" } {
            $typeOS = "Windows 7"
            break
        }
    
        { $_ -match "Windows Vista" } {
            $typeOS = "Windows Vista"
            break
        }
        Default {
            $typeOS = "Unknown"
        }
    }
    

    try {
        $today = (Get-Date)
        if ($typeOS -eq "Windows 11") {
            $matchedOS = $OSTableWindows11 | Where-Object { $_.Build -eq $currentBuild } | Select-Object -First 1
            if ($null -ne $matchedOS) {
                $dateEndSupport = $matchedOS.EndOfSupport
                if (![string]::IsNullOrEmpty($matchedOS.MatchProductName) -and $productName -match $matchedOS.MatchProductName) {
                    $dateEndSupport = $matchedOS.EndOfSupport2
                }
                Write-Verbose "Today: $($today.ToString("yyyy-MM-dd"))" 
                Write-Verbose "EndOfSupport: $dateEndSupport"  
                if ($today -lt [DateTime]$dateEndSupport) {
                    $Findings = "$productName is supported (OS Build: $currentBuild, $productName Version: $displayVersion)"
                    $Status = "Effective"
                }
                else {
                    $Findings = "$productName is not supported (OS Build: $currentBuild, $productName Version: $displayVersion)"
                    $Status = "Ineffective"
                }
                
            }
            else {
                $Findings = "The build number could not be detected, You would need to upgrade the Assesor. (OS Build: $currentBuild, $productName Version: $displayVersion)"
                $Status = "No Visibility"
                $dateEndSupport = "Unknown"
            }
        }
        elseif ($typeOS -eq "Windows 10") {
            if ($IsESU) {
                $matchedOS = $OSTableWindows10 | Where-Object { $_.Build -eq $currentBuild -and $productName -match $matchedOS.MatchProductName } | Select-Object -First 1
            }
            else {
                $matchedOS = $OSTableWindows10 | Where-Object { $_.Build -eq $currentBuild } | Select-Object -First 1
            }
    
            if ($null -ne $matchedOS) {
                $dateEndSupport = $matchedOS.EndOfSupport
                if ($IsESU) {
                    #$matchedOS.ProductName.contains("LTSC")
                    $dateEndSupport = $matchedOS.EndOfSupportExtendedSupport
                }
                Write-Verbose "Today: $($today.ToString("yyyy-MM-dd"))" 
                Write-Verbose "EndOfSupport: $dateEndSupport"  
                if ($today -lt [DateTime]$dateEndSupport) {
                    $Findings = "$productName is supported (OS Build: $currentBuild, $productName Version: $displayVersion)"
                    $Status = "Effective"
                }
                else {
                    $Findings = "$productName is not supported (OS Build: $currentBuild, $productName Version: $displayVersion)"
                    $Status = "Ineffective"
                }
            }
            else {
                $Findings = "The build number could not be detected, You would need to upgrade the Assesor. (OS Build: $currentBuild, $productName Version: $displayVersion)"
                $Status = "No Visibility"
                $dateEndSupport = "Unknown"
            }
        
        }
        else {
            $Findings = "$productName is an unsupported version (OS Build: $currentBuild, $productName Version: $displayVersion)"
            $Status = "Ineffective"
        }
    }
    catch {
        $Findings = "The build number could not be detected, You would need to upgrade the Assesor. (OS Build: $currentBuild, $productName Version: $displayVersion)"
        $Status = "No Visibility"
        $dateEndSupport = "Unknown"
    }

    

    $services = @(Get-VulScanner) + @(Get-Service -Name("QualysAgent", "CSFalconService", "Tenable Nessus", "Sense")   -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq "Running" -and $_.StartType -eq "Automatic" })
    Write-VerboseInfo -InputObject "$($services | Out-String)"
    $services = $services | Select-Object -First 1


    if ($services) {
        if ($services.Name -eq "InsightVM") {
            $countDevicesUnsupported = ($(try { (Import-Csv -Path "$PSScriptRoot\$($services.Name)_UnsupportedOS.csv") }catch {}))
            if (($countDevicesUnsupported | Measure-Object).Count) {
                $ShortFindings += "`n$($services.DisplayName) detected the following unsupported operating systems: $(@($countDevicesUnsupported."Software Name" | ForEach-Object { (Get-culture).TextInfo.ToTitleCase(($_ -replace "obsolete version|obsolete").Trim())} ) -join ', ')"
            }
            else {
                $ShortFindings += "`n$($services.DisplayName) didn't detected any unsupported operating systems."
            }
        }
    }
    else {
        # $Status = "Ineffective"
        # $Findings = "No vulnerability scanner was found to be monitoring this device."
    }

    return [ordered]@{
        Status        = $Status
        Findings      = $Findings
        ShortFindings = $ShortFindings
    }
    
}

function Set-TagsByOSName {
    [CmdletBinding()]
    param (
    )

    if ($global:GlobalBoundParameters.ContainsKey('InternetFacing')) {
        Write-Verbose "Set-TagsByOSName Already Set: InternetFacing"
    }

    
    
    #server define do nothing
    if ($global:GlobalBoundParameters.ContainsKey('Server')) {
        Write-Verbose "Set-TagsByOSName Already Set: Server"
        return
    }
     
    #workstation define do nothing
    if ($global:GlobalBoundParameters.ContainsKey('Workstation')) {
        Write-Verbose "Set-TagsByOSName Already Set: Workstation"
        return
    }

    $osName = (Get-CimInstance Win32_OperatingSystem).Caption
    # $osName = "Microsoft Windows Server 10 Pro N"
    Write-Verbose "Set-TagsByOSName: $osName"

    if ($osName.Contains("Server")) {
        $global:GlobalBoundParameters['Server'] = $true
        Write-Verbose "Set-TagsByOSName: Server"
    }
    else {
        #anything else is Workstation
        $global:GlobalBoundParameters['Workstation'] = $true
        Write-Verbose "Set-TagsByOSName: Workstation"
    }
}


# Patch applications
function Test-No-Longer-Supported-Software-Broswers {
    [CmdletBinding()]
    param (
    )
    $chromiumBased = @(
        "Google Chrome",
        "Microsoft Edge"
        "Brave"
    )
    $chromiumMinimumSupportedVersion = [System.Version]"109.0"
    #Standard is current version and StandardDateEndSupport is still unknown lets say 1 day ahead to keep it simple
    $firefoxMinimumSupportedVersion = @{Standard = [System.Version]"42.0"; StandardDateEndSupport = [DateTime](Get-Date).Date.addDays(1); ESR = [System.Version]"128.0"; ERSDateEndSupport = [DateTime]"2025-09-16" }

    $browsers = (Get-BrowsersInstalled)
    Write-VerboseInfo -InputObject "$($browsers | Out-String)" 
    
    # #test force Ineffective old version
    # $browsers[0].Version = [System.Version]"108.0"
    # $browsers[1].Version = [System.Version]"108.0"
    # $browsers[2].Version = [System.Version]"108.0"
    # $browsers[3].Version = [System.Version]"108.0"

    $browsersUnsupported = @(foreach ($browser in $browsers) {
            if ($chromiumBased -contains $browser.DisplayName) {      
                if ($browser.Version -lt $chromiumMinimumSupportedVersion) {
                    [PSCustomObject]@{
                        Name    = $browser.DisplayName
                        Version = $browser.Version
                        Status  = "Unsupported"
                    }
                }   
            }
            elseif ($browser.DisplayName -match "Mozilla Firefox") {     
                $firefoxERS = try { ([System.IO.File]::ReadAllText( "$([System.IO.Path]::GetDirectoryName($browser.ExecutablePath))\application.ini")) -match "firefox-esr" }catch { $false } 
                $version = if ($firefoxERS) { $firefoxMinimumSupportedVersion.ESR } else { $firefoxMinimumSupportedVersion.Standard }
                $endDateSupport = if ($firefoxERS) { $firefoxMinimumSupportedVersion.ERSDateEndSupport } else { $firefoxMinimumSupportedVersion.StandardDateEndSupport }
                $currentDate = (Get-Date).Date

                if (($browser.Version -lt $version) -or ($endDateSupport -lt $currentDate)) {  
                    [PSCustomObject]@{
                        Name    = $browser.DisplayName
                        Version = $browser.Version
                        Status  = "Unsupported"
                    }
                } 

            }
        })

    return $browsersUnsupported
}

function Test-No-Longer-Supported-Software-Office {
    [CmdletBinding()]
    param (
    )
    
    $officeInstalled = (Get-Package | Where-Object Name -match "Microsoft Office ").Name
    $officeUnsupported = $null
    Write-VerboseInfo -InputObject "Office Installed: $officeInstalled"
    #test force Ineffective
    # $officeInstalled = "Microsoft Office 2013"

    $version = "16.0" #supported version 
    if ($officeInstalled) {
        switch ($officeInstalled) {
            { $_ -match "365" } {
                $endDateSupport = [DateTime](Get-Date).Date.addDays(1) #unknown end of support
                break
            }

            { $_ -match "LTSC.*2024" } {
                $endDateSupport = [DateTime]"2029-10-09"
                break
            }

            # { $_ -match "2024" } {
            #     Write-Host "LTSC 2024"
            #     break
            # }

            { $_ -match "2021" } {
                $endDateSupport = [DateTime]"2026-10-13"
                break
            }

            { $_ -match "2019|2016" } {
                $endDateSupport = [DateTime]"2025-10-14"
                break
            }

            Default {
                $officeUnsupported = [PSCustomObject]@{
                    Name    = $officeInstalled
                    Version = "<=15.0"
                    Status  = "Unsupported"
                }
            }
        }
        
        if ($null -ne $endDateSupport -and ($endDateSupport -lt (Get-Date).Date)) {
            $officeUnsupported = [PSCustomObject]@{
                Name    = $officeInstalled
                Version = $version
                Status  = "Unsupported"
            }
        }

    }
    else {
        Write-VerboseInfo -InputObject "Office not installed"
    }


    return $officeUnsupported 

}

function Get-Software-Adobe-Acrobat {
    [CmdletBinding()]
    param (
    )
    
    $displayName = ""
    $version = $null
    $installPath = $null
    $installDate = $null
    $registryPaths = @(
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"
    )
    
    try {
        foreach ($path in $registryPaths) {
            $subKeys = Get-ChildItem -Path $path -ErrorAction SilentlyContinue
            foreach ($subKey in $subKeys) {
                $displayName = Get-ItemProperty -Path $subKey.PSPath -Name DisplayName -ErrorAction SilentlyContinue | Select-Object -ExpandProperty DisplayName -ErrorAction SilentlyContinue
                if ($displayName -like "*Adobe Acrobat*") {
                    $installPath = (Get-ItemProperty -Path $subKey.PSPath -Name InstallLocation -ErrorAction SilentlyContinue | Select-Object -ExpandProperty InstallLocation -ErrorAction SilentlyContinue)
                    $installPath = ((Get-ChildItem -Path $installPath -Recurse -Filter "Acrobat.exe" -ErrorAction SilentlyContinue) | Select-Object -First 1).FullName
                    $installDate = Get-ItemProperty -Path $subKey.PSPath -Name InstallDate -ErrorAction SilentlyContinue | Select-Object -ExpandProperty InstallDate -ErrorAction SilentlyContinue
                    try {
                        $installDate = [datetime]::ParseExact($installDate, 'yyyyMMdd', $null)
                    }
                    catch {
                        $installDate = $null
                    }
                    $version = Get-ItemProperty -Path $subKey.PSPath -Name DisplayVersion -ErrorAction SilentlyContinue | Select-Object -ExpandProperty DisplayVersion -ErrorAction SilentlyContinue
                    break
                }
            }
            if ( $version) {
                $version = [System.Version]$version
                break
            }
            else {
                $version = $null
                $displayName = ""
            }
        }
    
    }
    catch {
    
    }

    return  [PSCustomObject]@{
        InstallPath = $installPath
        DisplayName = $displayName
        Version     = $version
        InstallDate = $installDate
    }
}

function Get-Software-Adobe-Acrobat-DateVersionTable {
    $versionTable = $null

    if ($global:IsOfflineMode) {
        $versionTable = $global:LocalCacheData.AdobeAcrobat
        return $versionTable
    }
    
    function ReplaceMonth {
        param ( 
            [Parameter(Position = 0)] 
            [string]$Date
        )
    
        if ($Date -match "Jan") {
            return  $Date -replace "January|Janu|Jan", "January"
        }
        if ($Date -match "Feb") {
            return  $Date -replace "February|Febr|Feb", "February"
        }
        if ($Date -match "Mar") {
            return  $Date -replace "March|Mar", "March"
        }
        if ($Date -match "Apr") {
            return  $Date -replace "April|Apr", "April"
        }
        if ($Date -match "May") {
            return  $Date -replace "May", "May"
        }
        if ($Date -match "Jun") {
            return  $Date -replace "June|Jun", "June"
        }
        if ($Date -match "Jul") {
            return  $Date -replace "July|Jule|Jul", "July"
        }
        if ($Date -match "Aug") {
            return  $Date -replace "August|Augu|Aug", "August"
        }
        if ($Date -match "Sep") {
            return  $Date -replace "September|Sept|Sep", "September"
        }
        if ($Date -match "Oct") {
            return  $Date -replace "October|Octo|Oct", "October"
        }
        if ($Date -match "Nov") {
            return  $Date -replace "November|Nov", "November"
        }
        if ($Date -match "Dec") {
            return  $Date -replace "December|Dec", "December"
        }
    
    }

    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls, [Net.SecurityProtocolType]::Tls11, [Net.SecurityProtocolType]::Tls12, [Net.SecurityProtocolType]::Ssl3

        $request = Invoke-WebRequest -UseBasicParsing -Uri "https://www.adobe.com/devnet-docs/acrobatetk/tools/ReleaseNotesDC/index.html" `
            -UserAgent "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36" `
            -Headers @{
            "authority"                 = "www.adobe.com"
            "method"                    = "GET"
            "path"                      = "/devnet-docs/acrobatetk/tools/ReleaseNotesDC/index.html"
            "scheme"                    = "https"
            "accept"                    = "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8"
            "accept-encoding"           = "gzip, deflate, br, zstd"
            "accept-language"           = "es-ES,es;q=0.8"
            "priority"                  = "u=0, i"
            "sec-ch-ua"                 = "`"Brave`";v=`"131`", `"Chromium`";v=`"131`", `"Not_A Brand`";v=`"24`""
            "sec-ch-ua-mobile"          = "?0"
            "sec-ch-ua-platform"        = "`"Windows`""
            "sec-fetch-dest"            = "document"
            "sec-fetch-mode"            = "navigate"
            "sec-fetch-site"            = "none"
            "sec-fetch-user"            = "?1"
            "sec-gpc"                   = "1"
            "upgrade-insecure-requests" = "1"
        }

        $matches = [regex]::Matches( $request.Content , '<span class="std std-ref">(.*?)</span>')
        
        $versionTable = @( foreach ($match in $matches) {
                $value = $match.Groups[1].Value.Trim()
                # Write-Host $value 
                $regex = [regex]'((Jan|January)|(Feb|February)|(Mar|March)|(Apr|April)|May|(Jun|June)|(Jul|July)|(Aug|August)|(Sep|Sept|September)|(Oct|October)|(Nov|November)|(Dec|December)) \d{1,2}, \d{4}(?=\s|$)'
                $date = $regex.Match($value).Value
                # Write-Host "$date -> $(ReplaceMonth $date)" -ForegroundColor Green
                try {
                    $version = [System.Version]($value -split " ")[0]
                    $date = [datetime]::ParseExact((ReplaceMonth $date), [string[]]@("MMMM dd, yyyy", "MMMM d, yyyy"), [cultureinfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::None) 

                    [PSCustomObject]@{
                        Version     = $version
                        ReleaseDate = $date
                    }
                }
                catch {
                    # Write-Host  $value -ForegroundColor Red
                    # Write-Host $_.Exception.Message  -ForegroundColor Red
                }
            })
    }
    catch {
    }


    return $versionTable
}

function Get-Software-Adobe-Acrobat-VersionTable {
    $versionTable = $null

    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls, [Net.SecurityProtocolType]::Tls11, [Net.SecurityProtocolType]::Tls12, [Net.SecurityProtocolType]::Ssl3

        $request = Invoke-WebRequest -UseBasicParsing -Uri "https://www.adobe.com/devnet-docs/acrobatetk/tools/ReleaseNotesDC/index.html" `
            -UserAgent "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36" `
            -Headers @{
            "authority"                 = "www.adobe.com"
            "method"                    = "GET"
            "path"                      = "/devnet-docs/acrobatetk/tools/ReleaseNotesDC/index.html"
            "scheme"                    = "https"
            "accept"                    = "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8"
            "accept-encoding"           = "gzip, deflate, br, zstd"
            "accept-language"           = "es-ES,es;q=0.8"
            "priority"                  = "u=0, i"
            "sec-ch-ua"                 = "`"Brave`";v=`"131`", `"Chromium`";v=`"131`", `"Not_A Brand`";v=`"24`""
            "sec-ch-ua-mobile"          = "?0"
            "sec-ch-ua-platform"        = "`"Windows`""
            "sec-fetch-dest"            = "document"
            "sec-fetch-mode"            = "navigate"
            "sec-fetch-site"            = "none"
            "sec-fetch-user"            = "?1"
            "sec-gpc"                   = "1"
            "upgrade-insecure-requests" = "1"
        }
        $matches = [regex]::Matches( $request.Content , '<tr class="row-odd"><td><p>(.*?)<\/p><\/td>')
        $versionTable = @(foreach ($match in $matches) {
                $match.Groups[1].Value.Trim()
            })

    }
    catch {
    }


    return $versionTable
}


function Test-No-Longer-Supported-Software-Log4j {
    [CmdletBinding()]
    param (
    )
    $unsupported = $null

    $log4jPaths = @("$env:ProgramFiles", "${env:ProgramFiles(x86)}") 
    $log4j = foreach ($path in $log4jPaths) {
        $file = Get-ChildItem -Recurse -Path $path  -Filter "log4j*.jar" -ErrorAction SilentlyContinue   | select-object -First 1
        if ($file) {
            [PSCustomObject]@{
                Path           = $file.FullName
                Name           = $file.Name
                FileVersion    = [System.Version]([System.Diagnostics.FileVersionInfo]::GetVersionInfo($file.FullName).FileVersion)
                ProductVersion = [System.Version]([System.Diagnostics.FileVersionInfo]::GetVersionInfo($file.FullName).ProductVersion)
                LastWriteTime  = $file.LastWriteTime
            }
            break
        }
    }  
    if ($log4j) {
        # $version = [System.Version](($log4j.Name).Replace("api-", "") -replace "log4j-(.*).jar", '$1')
        $version = [System.Version]([regex]::Match($log4j.Name, '(\d+\.\d+\.\d+)').Groups[1].Value)
        if (!($version -ge [System.Version]"2.13.0")) {
            $unsupported = [PSCustomObject]@{
                Name    = $log4j.Name
                Version = $version
                Status  = "Unsupported"
            }
        }
    }
    
    return $unsupported
}
function Test-No-Longer-Supported-Software-msxml4 {
    [CmdletBinding()]
    param (
    )
    $unsupported = $null

    $xml4Path = "$([Environment]::GetFolderPath([System.Environment+SpecialFolder]::SystemX86))\msxml4.dll"
    if ([System.IO.File]::Exists($xml4Path)) {
        $unsupported = [PSCustomObject]@{
            Name    = "msxml4.dll"
            Version = [System.Version]"4.0.0.0"
            Status  = "Unsupported"
        }
    }

    return $unsupported
}

function Test-No-Longer-Supported-Software-Silverlight {
    [CmdletBinding()]
    param (
    )
    $unsupported = $null

    $regUnistall = "HKLM:\SOFTWARE\Microsoft\Office\ClickToRun", "HKLM:\SOFTWARE\Wow6432node\Microsoft\Windows\CurrentVersion\Uninstall",
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"

    $unsupported = @(($regUnistall | Foreach-Object {
    ( Get-ItemProperty "${_}\*"  -ErrorAction SilentlyContinue ) | Where-Object {
                    $_.DisplayName -match "Silverlight" -and $_.DisplayVersion
                } 
            } | Select-Object @{n = "Name"; e = { $_.DisplayName } }, @{n = "Version"; e = { ([System.Version]$_.DisplayVersion) } } , @{n = "Status"; e = { "Unsupported" } } | Select-Object -First 1
        ))

    return $unsupported

}



function Test-No-Longer-Supported-Software-Adobe-Acrobat {
    [CmdletBinding()]
    param (
    )

    $adobeUnsupported = $null
    
    $adobe = Get-Software-Adobe-Acrobat
    $displayName = $adobe.DisplayName
    $version = $adobe.Version

    if ($version) {
        Write-VerboseInfo -InputObject "$displayName Version: $version"
        $versionTable = Get-Software-Adobe-Acrobat-VersionTable
        #test force Ineffective comment line bellow
        $versionsub = $version.ToString().Substring(0, $version.ToString().Length - 2)
        if (@($versionTable -notmatch $versionsub).Count -eq 0) {
            Write-VerboseInfo -InputObject "Not Found: $displayName Version: $version Versionsub: $versionsub"
            $adobeUnsupported = [PSCustomObject]@{
                Name    = $displayName
                Version = $version
                Status  = "Unsupported"
            }
        }

    }

    return $adobeUnsupported
}

function Test-No-Longer-Supported-Software-EmailClient {
    [CmdletBinding()]
    param (
    )

    $emailClientUnsupported = $null

    $officeExecutablesInfo = @{
        "OUTLOOK.EXE" = "Outlook"
    }
    $OfficeInstalleds = Get-OfficeInstalled -OfficeExecutablesInfo $officeExecutablesInfo -Verbose:$(if ($PSBoundParameters.Verbose.IsPresent) { $true } else { $false }) | Select-Object -First 1
    
    
    if ($OfficeInstalleds.Apps."OUTLOOK".Installed) {
        Write-VerboseInfo -InputObject "Found installed: Outlook"
        $officeUnsupported = Test-No-Longer-Supported-Software-Office
        #test force Ineffective
        if ($officeUnsupported) {
            $emailClientUnsupported = [PSCustomObject]@{
                Name    = "Outlook"
                Status  = "Unsupported"
                Version = $OfficeInstalleds.OfficeVersion
            }
        }

    }


    return $emailClientUnsupported
}

function Test-No-Longer-Supported-Software-Flash-Player {
    [CmdletBinding()]
    param (
    )
    #https://www.catalog.update.microsoft.com/Search.aspx?q=KB4577586&p=1

    $flashPlayerUnsupported = $null

    $osAffectedPattern = @('^.*Windows 10.*(?:1507|1607|1703|1709|1803|1809|1903|1909|2004|20H2).*',
        '^.*Windows Embedded 8.*'
        '^.*Windows 8.1.*',
        '^.*Windows Server 2012.*',
        '^.*Windows Server 2012 R2.*',
        '^.*Windows Server 2016.*',
        '^.*Windows Server 2019.*',
        '^.*Windows Server.*(?:1903|1909|2004|20H2).*'
        # , '^.*Windows 10.*' #test force ineffective
    )

    $productName = (Get-CimInstance Win32_OperatingSystem).Caption
    $displayVersion = ((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name DisplayVersion -ErrorAction Stop).DisplayVersion)
    $OSNameVersion = "$productName Version $displayVersion"
    Write-VerboseInfo -InputObject "OSNameVersion: $OSNameVersion"

    If (@($osAffectedPattern | ForEach-Object { ($OSNameVersion -match $_) } ) -contains $true) {
        Write-VerboseInfo -InputObject "OS may require Flash Player removal: $OSNameVersion"
        if (!(((Get-HotFix).HotFixID) -contains 'KB4577586')) {
            $flashPlayerUnsupported = [PSCustomObject]@{
                Status = "Unsupported"
                Name   = "Adobe Flash Player"
            }
        }

    }

    return $flashPlayerUnsupported
}

#ISM-1704
function Test-No-Longer-Supported-Software {
    [CmdletBinding()]
    param (
    )
    Write-VerboseInfo -Title "Test-M1-Patch-Applications - ISM-1704"

    $Status = ""
    $Findings = ""
    $ShortFindings = ""

    # check common browser
    $browsersUnsupported = Test-No-Longer-Supported-Software-Broswers
    Write-VerboseInfo -InputObject "$($browsersUnsupported | Out-String)"

    # check Adobe
    $adobeUnsupported = Test-No-Longer-Supported-Software-Adobe-Acrobat
    Write-VerboseInfo -InputObject "$($adobeUnsupported | Out-String)"

    #check msxml4
    $msxml4Unsupported = Test-No-Longer-Supported-Software-msxml4
    # Write-VerboseInfo -InputObject "$($msxml4Unsupported | Out-String)"

    #check log4j
    $log4jUnsupported = Test-No-Longer-Supported-Software-Log4j
    # Write-VerboseInfo -InputObject "$($log4jUnsupported | Out-String)"

    #check Silverlight
    $silverlightUnsupported = Test-No-Longer-Supported-Software-Silverlight
    # Write-VerboseInfo -InputObject "$($silverlightUnsupported | Out-String)"

    # check Office
    $officeUnsupported = Test-No-Longer-Supported-Software-Office
    Write-VerboseInfo -InputObject "$($officeUnsupported | Out-String)"

    # email Client outlook
    $emailClientUnsupported = Test-No-Longer-Supported-Software-EmailClient
    Write-VerboseInfo -InputObject "$($emailClientUnsupported | Out-String)"

    #check Adobe Flash Player not installed
    $flashPlayerUnsupported = Test-No-Longer-Supported-Software-Flash-Player
    # Write-VerboseInfo -InputObject "$($flashPlayerUnsupported | Out-String)"
    
    if (!$browsersUnsupported -and !$adobeUnsupported -and !$officeUnsupported -and !$emailClientUnsupported -and !$flashPlayerUnsupported -and !$msxml4Unsupported -and !$log4jUnsupported -and !$silverlightUnsupported) {
        $Status = "Effective" 
        $Findings = "No unsupported software was found to be installed on $($env:COMPUTERNAME)."
        $ShortFindings = "No unsupported software was found on $($env:COMPUTERNAME).`n"
    }
    else {
        $ShortFindings = "Unsupported software was found on $($env:COMPUTERNAME).`n"
    }
    

    foreach ($broswer in $browsersUnsupported) {
        if ($broswer.Status -eq "Unsupported") {
            $Findings = "$($browsersUnsupported.Name) $($browsersUnsupported.Version) was found on the device $($env:COMPUTERNAME) and is no longer supported.`n"
        }
    }

    if ($adobeUnsupported) {
        $Status = "Ineffective"
        $Findings += " $($adobeUnsupported.Name) $($adobeUnsupported.Version) was found on the device $($env:COMPUTERNAME) and is no longer supported.`n"
    }

    if ($msxml4Unsupported) {
        $Status = "Ineffective"
        $Findings += " $($msxml4Unsupported.Name) was found on the device $($env:COMPUTERNAME) and is no longer supported.`n"
    }

    if ($log4jUnsupported) {
        $Status = "Ineffective"
        $Findings += " $($log4jUnsupported.Name) was found on the device $($env:COMPUTERNAME) and is no longer supported.`n"
    }

    if ($silverlightUnsupported) {
        $Status = "Ineffective"
        $Findings += " $($silverlightUnsupported.Name) $($silverlightUnsupported.Version) was found on the device $($env:COMPUTERNAME) and is no longer supported.`n"
    }

    if ($officeUnsupported ) {
        $Status = "Ineffective"
        $Findings += " $($officeUnsupported.Name) $($officeUnsupported.Version) was found on the device $($env:COMPUTERNAME) and is no longer supported.`n"
    }


    if ($emailClientUnsupported ) {
        $Status = "Ineffective"
        $Findings += " $($emailClientUnsupported.Name) $($emailClientUnsupported.Version) was found on the device $($env:COMPUTERNAME) and is no longer supported.`n"
    }

    if ($flashPlayerUnsupported) {
        $Status = "Ineffective"
        $Findings += " $($flashPlayerUnsupported.Name) removal update has not been applied.`n"
    }

    if ((CheckISMIsAffectedByURLConnection -ISM "ISM-1704")) {
        $ShortFindings = "Due to technical limitations, this control has experienced failure at a specific point. See Limitations sections for further details."
    }


    $services = @(Get-VulScanner) + @(Get-Service -Name("QualysAgent", "CSFalconService", "Tenable Nessus", "Sense")   -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq "Running" -and $_.StartType -eq "Automatic" })
    Write-VerboseInfo -InputObject "$($services | Out-String)"
    $services = $services | Select-Object -First 1


    if ($services) {
        if ($Findings) {
            $Findings += "Vulnerability scanner was found to be running on the device. The vulnerability scanner '$($services.DisplayName)' was found and has an up-to-date vulnerability database."
        }
        else {
            $Findings = "Vulnerability scanner was found to be running on the device. The vulnerability scanner '$($services.DisplayName)' was found and has an up-to-date vulnerability database."
        }
        if ($services.Name -eq "InsightVM") {
            $obsolete = $(try { (Import-Csv -Path "$PSScriptRoot\$($services.Name)_Obsolete.csv") }catch {}) 
            if ($obsolete.Count -or ($Status -eq "Ineffective")) {
                $Status = "Ineffective"
                if ($obsolete.Count) {
                    $ShortFindings += "$($services.DisplayName) detected the following obsolete software: $(($obsolete."Software Name" -join ", ") -replace " obsolete")."
                }
            }
            else {
                $Status = "Effective"
                $ShortFindings += "$($services.DisplayName) didn't detected any obsolete software."
            }
        }
    }
    else {
        $Status = "Ineffective"
        # $Findings = "No vulnerability scanner was found to be monitoring this device."
        $Findings = "No vulnerability scanner was found to be monitoring the device $env:USERNAME."
    }


    return [ordered]@{
        Status        = $Status
        Findings      = $Findings.Trim().TrimEnd("`n")
        ShortFindings = $ShortFindings
    }

}

function Test-No-Longer-Supported-Software-Within2Weeks-Broswers-VersionTableChrome {
    [CmdletBinding()]
    param (
    )

    if ($global:IsOfflineMode) {
        $versionTable = $global:LocalCacheData.Chrome
        return $versionTable
    }

    $session = New-Object Microsoft.PowerShell.Commands.WebRequestSession
    $session.UserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    $request = Invoke-WebRequest -UseBasicParsing -Uri "https://chromiumdash.appspot.com/fetch_releases?channel=Stable&platform=Windows&num=299&offset=0" `
        -WebSession $session `
        -Headers @{
        "authority"          = "chromiumdash.appspot.com"
        "method"             = "GET"
        "path"               = "/fetch_releases?channel=Stable&platform=Windows&num=6&offset=0"
        "scheme"             = "https"
        "accept"             = "application/json"
        "accept-encoding"    = "gzip, deflate, br, zstd"
        "accept-language"    = "en,es-419;q=0.9,es;q=0.8"
        "priority"           = "u=1, i"
        "referer"            = "https://chromiumdash.appspot.com/releases?platform=Windows"
        "sec-ch-ua"          = "`"Google Chrome`";v=`"131`", `"Chromium`";v=`"131`", `"Not_A Brand`";v=`"24`""
        "sec-ch-ua-mobile"   = "?0"
        "sec-ch-ua-platform" = "`"Windows`""
        "sec-fetch-dest"     = "empty"
        "sec-fetch-mode"     = "cors"
        "sec-fetch-site"     = "same-origin"
    }

    $versionTable = @($request | ConvertFrom-Json |  ForEach-Object { $_ } | ForEach-Object {
            [PSCustomObject]@{
                Date    = ([System.DateTimeOffset]::FromUnixTimeMilliseconds($_.time)).DateTime  
                Version = [System.Version]$_.version
            }
        } | Sort-Object -Property  Date -Descending) 
    # | Sort-Object -Property  Time -Descending
    return ($versionTable | Sort-Object -Property  Version -Descending)
}

function Test-No-Longer-Supported-Software-Within2Weeks-Broswers-VersionTableEdge {
    [CmdletBinding()]
    param (
    )

    if ($global:IsOfflineMode) {
        $versionTable = $global:LocalCacheData.Edge
        return $versionTable
    }


    $session = New-Object Microsoft.PowerShell.Commands.WebRequestSession
    $session.UserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    $request = Invoke-WebRequest -UseBasicParsing -Uri "https://learn.microsoft.com/en-us/deployedge/microsoft-edge-relnote-stable-channel" `
        -WebSession $session `
        -Headers @{
        "authority"                 = "learn.microsoft.com"
        "method"                    = "GET"
        "path"                      = "/en-us/deployedge/microsoft-edge-relnote-stable-channel"
        "scheme"                    = "https"
        "accept"                    = "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7"
        "accept-encoding"           = "gzip, deflate, br, zstd"
        "accept-language"           = "en"
        "priority"                  = "u=0, i"
        "sec-ch-ua"                 = "`"Google Chrome`";v=`"131`", `"Chromium`";v=`"131`", `"Not_A Brand`";v=`"24`""
        "sec-ch-ua-mobile"          = "?0"
        "sec-ch-ua-platform"        = "`"Windows`""
        "sec-fetch-dest"            = "document"
        "sec-fetch-mode"            = "navigate"
        "sec-fetch-site"            = "none"
        "sec-fetch-user"            = "?1"
        "upgrade-insecure-requests" = "1"
    }
    $html = ([RegEx]::Match($request.Content, '(?s)id="center-doc-outline"(.*?)id="announcement"')).Value
    if ([string]::IsNullOrEmpty($html)) {
        $html = ([RegEx]::Match($request.Content, '(?s)id="center-doc-outline"(.*?)id="improved-reliability"')).Value
    }
    $versionTable = @(foreach ($match in  [RegEx]::Matches($html, 'Version\s+(\d+\.\d+\.\d+\.\d+): (\w+\s\d+,\s\d{4})')) {
            [PSCustomObject]@{
                Version = [System.Version]$match.Groups[1].Value
                Date    = [DateTime]::ParseExact($match.Groups[2].Value, "MMMM d, yyyy", $null) 
            }
        }) 
    return ($versionTable | Sort-Object -Property  Version -Descending)
}


function Test-No-Longer-Supported-Software-Within2Weeks-Broswers-VersionTableFirefox {
    [CmdletBinding()]
    param (
    )

    if ($global:IsOfflineMode) {
        $versionTable = $global:LocalCacheData.Firefox
        return $versionTable
    }

    $session = New-Object Microsoft.PowerShell.Commands.WebRequestSession
    $session.UserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    $request = Invoke-WebRequest -UseBasicParsing -Uri "https://whattrainisitnow.com/calendar/" `
        -WebSession $session `
        -Headers @{
        "authority"                 = "whattrainisitnow.com"
        "method"                    = "GET"
        "path"                      = "/calendar/"
        "scheme"                    = "https"
        "accept"                    = "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7"
        "accept-encoding"           = "gzip, deflate, br, zstd"
        "accept-language"           = "en"
        "priority"                  = "u=0, i"
        "sec-ch-ua"                 = "`"Google Chrome`";v=`"135`", `"Not-A.Brand`";v=`"8`", `"Chromium`";v=`"135`""
        "sec-ch-ua-mobile"          = "?0"
        "sec-ch-ua-platform"        = "`"Windows`""
        "sec-fetch-dest"            = "document"
        "sec-fetch-mode"            = "navigate"
        "sec-fetch-site"            = "none"
        "sec-fetch-user"            = "?1"
        "upgrade-insecure-requests" = "1"
    }

    $htmlContent = ([RegEx]::Match($request.Content, '(?s)id="Past_branch_dates">(.*?)</details>')).Value

    $htmlString = @"
    <!DOCTYPE html>
    <html lang="en">
    <head>
    </head>
    <body>
    $($htmlContent)
    </body>
    </html>
"@

    $htmlObj = $null
    $versionTable = $null
    try {
        $htmlObj = New-Object -ComObject "HTMLFile"
        $htmlObj.IHTMLDocument2_write(($htmlString))   
    }
    catch {
    }
    if ($null -ne $htmlObj) {
        $versionTable = @(foreach ($tr in $htmlObj.body.getElementsByTagName('tr')) {
                try {
                    [PSCustomObject]@{
                        Version = [System.Version]$tr.getElementsByTagName('td')[0].innerText
                        Date    = [DateTime]::ParseExact($tr.getElementsByTagName('td')[5].innerText, "yyyy-MM-dd", $null) 
                    }
                }
                catch {
        
                }
            })
    }
    return  $versionTable
    # return ($versionTable | Sort-Object -Property  Version -Descending)
}

function Get-Browsers-InstallDate {
    param (
        [string[]]$Browsers
    )
    $regUnistall = "HKLM:\SOFTWARE\Wow6432node\Microsoft\Windows\CurrentVersion\Uninstall",
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"

    if ($Browsers -match "Mozilla Firefox") {
        $date = $null
        try {
            $date = (Get-ChildItem ((Get-BrowsersInstalled) | Where-Object { $_ -match "Firefox" }).ExecutablePath).CreationTime
        }
        catch {}
        return  $date
    }

    return @(($regUnistall | Foreach-Object {
    ( Get-ItemProperty "${_}\*"  -ErrorAction SilentlyContinue ) | Where-Object {
                    $_.DisplayName -match ($browsers -join '|') -and $_.DisplayName -notmatch "Update|WebView2" #skip edge update and webview2
                } | Where-Object {
                    [System.IO.File]::Exists((($_.DisplayIcon) -split ",")[0])
                } | Select-Object @{
                    n = "InstallDate"; e = { try {
                            [datetime]::ParseExact((($_.InstallDate)) , 'yyyyMMdd', $null)
                        }
                        catch {
                            $null
                        } }
                }
            })) | Select-Object -First 1 | Select-Object -ExpandProperty InstallDate
}

function Test-No-Longer-Supported-Software-Within2Weeks-Broswers {
    [CmdletBinding()]
    param (
    )

    $browsers = (Get-BrowsersInstalled)
    Write-VerboseInfo -InputObject "$($browsers| Out-String )"
    
    $browsersDetails = foreach ($browser in $browsers) {
        $displayName = $browser.DisplayName
        $version = $browser.Version
        

        if ($displayName -match "Google Chrome") {
            $versionTableChrome = Test-No-Longer-Supported-Software-Within2Weeks-Broswers-VersionTableChrome
            Write-VerboseInfo -InputObject "$($versionTableChrome | Select-Object -First 10 | Out-String)" -BackgroundColor DarkBlue
            $installDate = Get-Browsers-InstallDate -Browsers @("Google Chrome")
            if ($version -in $versionTableChrome.Version) {
                $releaseDate = $versionTableChrome | Where-Object { $_.Version -eq $version } | Select-Object -ExpandProperty Date
                Write-VerboseInfo -InputObject "Found displayName: $displayName Version: $version ReleaseDate: $releaseDate InstallDate: $installDate Days after release: $(($installDate - $releaseDate).Days)"
                # $releaseDate = $releaseDate.addDays(-16) #force fail
                if ($installDate -and (($installDate - $releaseDate).Days -gt 14)) {
                    [PSCustomObject]@{
                        Name          = $displayName
                        Version       = $version
                        InstallDate   = $installDate
                        Status        = "UNPATCHED"
                        LatestVersion = $versionTableChrome.Version | Select-Object -First 1
                        ReleaseDate   = $releaseDate
                    }
                }
                else {
                    [PSCustomObject]@{
                        Name          = $displayName
                        Version       = $version
                        InstallDate   = $installDate
                        Status        = "PATCHED"
                        LatestVersion = $versionTableChrome.Version | Select-Object -First 1
                        ReleaseDate   = $releaseDate
                    }
                }
            }
            else {
                #is not latest version is unsupported
                Write-VerboseInfo -InputObject  "Version was not found in the versionTableChrome: $displayName Version: $version"
                $releaseDate = $versionTableChrome | Select-Object -First 1 | Select-Object -ExpandProperty Date
                $releaseDate = ([System.DateTimeOffset]::FromUnixTimeMilliseconds($releaseDate)).DateTime
                [PSCustomObject]@{
                    Name          = $displayName
                    Version       = $version
                    InstallDate   = $installDate
                    Status        = "UNPATCHED"
                    LatestVersion = $versionTableChrome.Version | Select-Object -First 1
                    ReleaseDate   = $releaseDate
                }
            }
            continue
        }
        
        if ($displayName -match "Microsoft Edge") {
            $versionTableEdge = Test-No-Longer-Supported-Software-Within2Weeks-Broswers-VersionTableEdge
            Write-VerboseInfo -InputObject "$($versionTableEdge | Select-Object -First 10 | Out-String)" -BackgroundColor DarkBlue
            $installDate = Get-Browsers-InstallDate -Browsers @("Microsoft Edge")
            if ($version -in $versionTableEdge.Version) {
                $releaseDate = $versionTableEdge | Where-Object { $_.Version -eq $version } | Select-Object -ExpandProperty Date
                Write-VerboseInfo -InputObject "Found displayName: $displayName Version: $version ReleaseDate: $releaseDate InstallDate: $installDate Days after release: $(($installDate - $releaseDate).Days)"
                # $releaseDate = $releaseDate.addDays(-16) #force fail
                if ($installDate -and (($installDate - $releaseDate).Days -gt 14)) {
                    [PSCustomObject]@{
                        Name          = $displayName
                        Version       = $version
                        InstallDate   = $installDate
                        Status        = "UNPATCHED"
                        LatestVersion = $versionTableEdge.Version | Select-Object -First 1
                        ReleaseDate   = $releaseDate
                    }
                }
                else {
                    [PSCustomObject]@{
                        Name          = $displayName
                        Version       = $version
                        InstallDate   = $installDate
                        Status        = "PATCHED"
                        LatestVersion = $versionTableEdge.Version | Select-Object -First 1
                        ReleaseDate   = $releaseDate
                    }
                }
            }
            else {
                #is not latest version is unsupported
                Write-VerboseInfo -InputObject  "Version was not found in the versionTableEdge: $displayName Version: $version"
                $releaseDate = $versionTableEdge | Select-Object -First 1 | Select-Object -ExpandProperty Date
                [PSCustomObject]@{
                    Name          = $displayName
                    Version       = $version
                    InstallDate   = $installDate
                    Status        = "UNPATCHED"
                    LatestVersion = $versionTableEdge.Version | Select-Object -First 1
                    ReleaseDate   = $releaseDate
                }
            }
            continue
        }

        if ($displayName -match "Mozilla Firefox") {
            $versionTableFirefox = Test-No-Longer-Supported-Software-Within2Weeks-Broswers-VersionTableFirefox
            Write-VerboseInfo -InputObject "$($versionTableFirefox | Select-Object -First 10 | Out-String)" -BackgroundColor DarkBlue
            $installDate = Get-Browsers-InstallDate -Browsers @("Mozilla Firefox")
            if ($version -in $versionTableFirefox.Version) {
                $releaseDate = $versionTableFirefox | Where-Object { $_.Version -eq $version } | Select-Object -ExpandProperty Date
                Write-VerboseInfo -InputObject "Found displayName: $displayName Version: $version ReleaseDate: $releaseDate InstallDate: $installDate Days after release: $(($installDate - $releaseDate).Days)"
                # $releaseDate = $releaseDate.addDays(-16) #force fail
                if ($installDate -and (($installDate - $releaseDate).Days -gt 14)) {
                    [PSCustomObject]@{
                        Name          = $displayName
                        Version       = $version
                        InstallDate   = $installDate
                        Status        = "UNPATCHED"
                        LatestVersion = $versionTableFirefox.Version | Select-Object -First 1
                        ReleaseDate   = $releaseDate
                    }
                }
                else {
                    [PSCustomObject]@{
                        Name          = $displayName
                        Version       = $version
                        InstallDate   = $installDate
                        Status        = "PATCHED"
                        LatestVersion = $versionTableFirefox.Version | Select-Object -First 1
                        ReleaseDate   = $releaseDate
                    }
                }
            }
            else {
                #is not latest version is unsupported
                Write-VerboseInfo -InputObject "Version was not found in the versionTableFirefox: $displayName Version: $version"
                $releaseDate = $versionTableFirefox | Select-Object -First 1 | Select-Object -ExpandProperty Date
                [PSCustomObject]@{
                    Name          = $displayName
                    Version       = $version
                    InstallDate   = $installDate
                    Status        = "UNPATCHED"
                    LatestVersion = $versionTableFirefox.Version | Select-Object -First 1
                    ReleaseDate   = $releaseDate
                }
            }
            continue
        }

        if ($displayName -match "Brave") {
            #TODO skip by now

        }
    }
    return $browsersDetails
}

function Test-No-Longer-Supported-Software-Within2Weeks-Adobe-Acrobat {
    [CmdletBinding()]
    param (
    )

    $adobeDetails = @()
    $adobe = Get-Software-Adobe-Acrobat
    $displayName = $adobe.DisplayName
    $version = $adobe.Version
    $installPath = $adobe.InstallPath
    $installDate = $adobe.InstallDate
    if ([string]::IsNullOrEmpty($displayName)) {
        Write-VerboseInfo -InputObject "Acrobat is not installed"
        return   $adobeDetails
    }
    Write-VerboseInfo -InputObject ($adobe | Out-String)

    if ($version -and $installPath) {
        Write-VerboseInfo -InputObject "$displayName Version: $version"
        $versionTable = Get-Software-Adobe-Acrobat-DateVersionTable 
        Write-VerboseInfo -InputObject "$($versionTable | Select-Object -First 10 | Out-String)" -BackgroundColor DarkBlue

        if ($version -in $versionTable.Version) {
            $releaseDate = $versionTable | Where-Object { $_.Version -eq $version } | Select-Object -ExpandProperty ReleaseDate
            Write-VerboseInfo -InputObject "$releaseDate - $installDate Days after release: $(($installDate - $releaseDate).Days)"
            # $releaseDate = $releaseDate.addDays(-16) #force fail
            if (($installDate - $releaseDate).Days -gt 14) {
                $adobeDetails += [PSCustomObject]@{
                    Name          = $displayName
                    Version       = $version
                    InstallDate   = $installDate
                    Status        = "UNPATCHED"
                    LatestVersion = $versionTable.Version | Select-Object -First 1
                    ReleaseDate   = $releaseDate
                }
            }
            else {
                $adobeDetails += [PSCustomObject]@{
                    Name          = $displayName
                    Version       = $version
                    InstallDate   = $installDate
                    Status        = "PATCHED"
                    LatestVersion = $versionTable.Version | Select-Object -First 1
                    ReleaseDate   = $releaseDate
                }
            }
        }
        else {
            #is not latest version is unsupported
            Write-VerboseInfo -InputObject  "Version was not found in the AdobeTable: $displayName Version: $version"
            $releaseDate = $versionTable | Select-Object -First 1 | Select-Object -ExpandProperty ReleaseDate
            $adobeDetails += [PSCustomObject]@{
                Name          = $displayName
                Version       = $version
                InstallDate   = $installDate
                Status        = "UNPATCHED"
                LatestVersion = $versionTable.Version | Select-Object -First 1
                ReleaseDate   = $releaseDate
            }
        }

    }

    return $adobeDetails
}

function Get-Office-Application-Information {
    param (
        [string]$ApplicationName
    )
    $excelPaths = @("$env:ProgramFiles\Microsoft Office", "${env:ProgramFiles(x86)}\Microsoft Office") 
    $excelInfo = foreach ($excelPath in $excelPaths) {
        $excelFound = Get-ChildItem -Recurse -Path $excelPath  -Filter $ApplicationName -ErrorAction SilentlyContinue | select-object -First 1
        if ($excelFound) {
            [PSCustomObject]@{
                Path           = $excelFound.FullName
                Name           = $excelFound.Name
                FileVersion    = [System.Version]([System.Diagnostics.FileVersionInfo]::GetVersionInfo($excelFound.FullName).FileVersion)
                ProductVersion = [System.Version]([System.Diagnostics.FileVersionInfo]::GetVersionInfo($excelFound.FullName).ProductVersion)
                LastWriteTime  = $excelFound.LastWriteTime
            }
            break
        }
    }  

    return $excelInfo
}

function Get-Office-UpdateHistoryTable {
    [CmdletBinding()]
    param (
    )

    if ($global:IsOfflineMode) {
        $officeData = $global:LocalCacheData.Office
        return $officeData
    }

    $session = New-Object Microsoft.PowerShell.Commands.WebRequestSession
    $session.UserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    $request = Invoke-WebRequest  -Uri "https://learn.microsoft.com/en-us/officeupdates/update-history-microsoft365-apps-by-date" `
        -WebSession $session `
        -Headers @{
        "authority"                 = "learn.microsoft.com"
        "method"                    = "GET"
        "path"                      = "/en-us/officeupdates/update-history-microsoft365-apps-by-date"
        "scheme"                    = "https"
        "accept"                    = "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7"
        "accept-encoding"           = "gzip, deflate, br, zstd"
        "accept-language"           = "en"
        "priority"                  = "u=0, i"
        "sec-ch-ua"                 = "`"Google Chrome`";v=`"131`", `"Chromium`";v=`"131`", `"Not_A Brand`";v=`"24`""
        "sec-ch-ua-mobile"          = "?0"
        "sec-ch-ua-platform"        = "`"Windows`""
        "sec-fetch-dest"            = "document"
        "sec-fetch-mode"            = "navigate"
        "sec-fetch-site"            = "none"
        "sec-fetch-user"            = "?1"
        "upgrade-insecure-requests" = "1"
    } -UseBasicParsing
    


    $trList = @()
    try {
        $content = $request.Content
        $data = [regex]::Matches($content, '(?s)(?<=id="version-history">Version History).*?(?="related-topics">Related topics)').Value
        $trList = [regex]::Matches($data, '(?s)(?<=<tr>).*?(?=</tr>)').Value
    }
    catch {
    
    }

    $CurrentChannel = @()
    $MonthlyEnterpriseChannel = @()
    $SemiAnnualEnterpriseChannelPreview = @()
    $SemiAnnualEnterpriseChannel = @()

    foreach ($tr in ($trList | Select-Object -Skip 1)) {
        $lines = $tr -split "`n"
        if ($lines.Count -ne 8) {
            continue
        }
    
        $year = [regex]::Matches($lines[1], '(?s)(?<=left;">).*?(?=</td>)').value.Trim()
        $month = [regex]::Matches($lines[2], '(?s)(?<=left;">).*?(?=</td>)').Value.Trim()
    

        $date = $null
        try {
            # Write-Host "Date: -$year $month-"
            $date = [datetime]::ParseExact("$year $month", [string[]]@("yyyy MMMM dd", "yyyy MMMM d"), [cultureinfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::None)  
            # Write-Host "$($date.ToString("dd-MM-yyyy"))" -ForegroundColor Green
        }
        catch {
            # Write-Host "$year $month  - $($_.Exception.Message)" -ForegroundColor Red
            break
        }

        $currentChannelText = ($lines[3]).Trim()
        $currentChannelText -split "<br>" | Select-String -Pattern "Version (\d+) \(Build (\d+\.\d+)\)" | ForEach-Object {
            $version = $_.Matches.Groups[1].Value  # Version captured group
            $build = $_.Matches.Groups[2].Value    # Build captured group
            # Write-Host "Version: $version, Build: $build"
            # Write-Host "Item: $item"

            $CurrentChannel += [PSCustomObject]@{
                DateFormat = $date.ToString("yyyy MMMM dd")
                Date       = $date
                Build      = $build
                Version    = $version
            }
        }


        $monthlyEnterpriseChannelText = ($lines[4]).Trim()
        $monthlyEnterpriseChannelText -split "<br>" | Select-String -Pattern "Version (\d+) \(Build (\d+\.\d+)\)" | ForEach-Object {
            $version = $_.Matches.Groups[1].Value  # Version captured group
            $build = $_.Matches.Groups[2].Value    # Build captured group
            # Write-Host "Version: $version, Build: $build"
            # Write-Host "Item: $item"

            $MonthlyEnterpriseChannel += [PSCustomObject]@{
                DateFormat = $date.ToString("yyyy MMMM dd")
                Date       = $date
                Build      = $build
                Version    = $version
            }
        }

        $SemiAnnualEnterpriseChannelPreviewText = ($lines[5]).Trim()
        $SemiAnnualEnterpriseChannelPreviewText -split "<br>" | Select-String -Pattern "Version (\d+) \(Build (\d+\.\d+)\)" | ForEach-Object {
            $version = $_.Matches.Groups[1].Value  # Version captured group
            $build = $_.Matches.Groups[2].Value    # Build captured group
            # Write-Host "Version: $version, Build: $build"
            # Write-Host "Item: $item"

            $SemiAnnualEnterpriseChannelPreview += [PSCustomObject]@{
                DateFormat = $date.ToString("yyyy MMMM dd")
                Date       = $date
                Build      = $build
                Version    = $version
            }
        }

        $SemiAnnualEnterpriseChannelText = ($lines[6]).Trim()
        $SemiAnnualEnterpriseChannelText -split "<br>" | Select-String -Pattern "Version (\d+) \(Build (\d+\.\d+)\)" | ForEach-Object {
            $version = $_.Matches.Groups[1].Value  # Version captured group
            $build = $_.Matches.Groups[2].Value    # Build captured group
            # Write-Host "Version: $version, Build: $build"
            # Write-Host "Item: $item"

            $SemiAnnualEnterpriseChannel += [PSCustomObject]@{
                DateFormat = $date.ToString("yyyy MMMM dd")
                Date       = $date
                Build      = $build
                Version    = $version
            }
        }
    
    }

    return [ordered]@{
        CurrentChannel                     = $CurrentChannel | Sort-Object -Property Date , Version -Descending 
        MonthlyEnterpriseChannel           = $MonthlyEnterpriseChannel | Sort-Object -Property Date , Version -Descending 
        SemiAnnualEnterpriseChannelPreview = $SemiAnnualEnterpriseChannelPreview | Sort-Object -Property Date , Version -Descending 
        SemiAnnualEnterpriseChannel        = $SemiAnnualEnterpriseChannel | Sort-Object -Property Date , Version -Descending 
    }
    
}

function Test-No-Longer-Supported-Software-Within2Weeks-Office {
    [CmdletBinding()]
    param (
    )
    

    $channels = @{
        "492350f6-3a01-4f97-b9c0-c7c6ddf67d60"     = "Current Channel"
        "55336b82-a18d-4dd6-b5f6-9e5095c314a6"     = "Monthly Enterprise Channel"
        "b8f9b850-328d-4355-9145-c59439a0c4cf"     = "Semi-Annual Enterprise Channel (Preview)"
        "7ffbc6bf-bc32-4f92-8982-f9dd17fd3114"     = "Semi-Annual Enterprise Channel"

        "MAP-492350f6-3a01-4f97-b9c0-c7c6ddf67d60" = "CurrentChannel"
        "MAP-55336b82-a18d-4dd6-b5f6-9e5095c314a6" = "MonthlyEnterpriseChannel"
        "MAP-b8f9b850-328d-4355-9145-c59439a0c4cf" = "SemiAnnualEnterpriseChannelPreview"
        "MAP-7ffbc6bf-bc32-4f92-8982-f9dd17fd3114" = "SemiAnnualEnterpriseChannel"
    }


    $officeInstalled = (Get-Package | Where-Object Name -match "Microsoft Office ").Name

    # $officeUnsupported = $null
    # Write-Verbose "Office Installed: $officeInstalled"
    $excel = Get-Office-Application-Information -ApplicationName "Excel.exe"
    if ([string]::IsNullOrEmpty($officeInstalled)) {
        $officeInstalled = (Get-ItemProperty  (Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*" -Name "DisplayVersion" -ErrorAction SilentlyContinue | Where-Object { $_.DisplayVersion -eq $excel.FileVersion -and $_.PSChildName -notlike "{*}" }).PSPath).DisplayName
    }

    if ($excel) {
        Write-VerboseInfo -InputObject "$($excel | Out-String )"
        $build = "$($excel.ProductVersion.Build.ToString()).$($excel.ProductVersion.Revision.ToString())"
        $channelID = ((Get-ItemProperty HKLM:\SOFTWARE\Microsoft\Office\ClickToRun\Configuration).CDNBaseUrl -replace "http://officecdn.microsoft.com/pr/")
        Write-VerboseInfo -InputObject "Office Installed: $officeInstalled $($excel.ProductVersion.ToString()) - $($channels.$channelID)" 
    
        $versionTable = (Get-Office-UpdateHistoryTable)."$($channels."MAP-$channelID")"  
        Write-VerboseInfo -InputObject "$($versionTable | Select-Object -First 10 | Out-String)" -BackgroundColor DarkBlue

        if ($versionTable) {
            # $build = "18129.20158" #Force to test 
            # $build = "17425.20176" #Force to test 
            $latestVersion = $versionTable | Select-Object -First 1
            $installedVersion = $versionTable | Where-Object { [System.Version]("$($_.build)") -eq [System.Version]"$build" } | Select-Object -Last 1
            $nextVersion = $versionTable | Where-Object { [System.Version]("$($_.build)") -ge [System.Version]"$build" } | Select-Object -Last 1 -Skip 1

            if ($installedVersion) {
                Write-VerboseInfo -InputObject "LastWriteTime: $($excel.LastWriteTime)"
                Write-VerboseInfo -InputObject "Installed Version: $($installedVersion.Build) - $($installedVersion.Date)"
                Write-VerboseInfo -InputObject "Next Version: $($nextVersion.Build) - $($nextVersion.Date)"
                Write-VerboseInfo -InputObject "Latest Version: $($latestVersion.Build) - $($latestVersion.Date)" 
                if ($installedVersion.Date -lt $nextVersion.Date) {
                    Write-VerboseInfo -InputObject "Patch available check if it still possible to install within 2 weeks of release date of next version"
                    $daysLeft = (New-TimeSpan -Start $installedVersion.Date -End $nextVersion.Date).Days
                    Write-VerboseInfo -InputObject "Days left between Installed Version Release Date and Next Version Release Date: $daysLeft"
                    $daysLeftInstalledvsReleaseDate = ($excel.LastWriteTime - $installedVersion.Date).Days
                    Write-VerboseInfo -InputObject "Days left between Installed Version and Installed Version Release Date: $($daysLeftInstalledvsReleaseDate)"
                    $currentDateVsNextReleaseDate = ((Get-Date) - $nextVersion.Date).Days
                    Write-VerboseInfo -InputObject "Days left between Current Date and Next Version Release Date: $currentDateVsNextReleaseDate"
                    if (($excel.LastWriteTime - $installedVersion.Date).Days -gt 14 -or ($currentDateVsNextReleaseDate -gt 14)) {
                        Write-Verbose "UNPATCHED Office was installed more than 2 weeks after release date of next version"
                        return [PSCustomObject]@{
                            Status   = "UNPATCHED"
                            Findings = "Installed more than 2 weeks after release date of next version. Installed $daysLeftInstalledvsReleaseDate days ago."
                            Office   = [PSCustomObject]@{
                                Name                           = $officeInstalled
                                Build                          = $installedVersion.Build
                                OfficeVersion                  = $installedVersion.Version
                                LastWriteTime                  = $excel.LastWriteTime
                                ProductVersion                 = $excel.ProductVersion
                                ReleaseDate                    = $installedVersion.Date
                                DaysLeftNextvsLatest           = $daysLeft
                                DaysLeftInstalledvsReleaseDate = $daysLeftInstalledvsReleaseDate
                                LatestVersion                  = $latestVersion.Build
                                LatestVersionReleaseDate       = $latestVersion.Date
                            }
                        }
                    }
                    else {
                        Write-VerboseInfo -InputObject "PATCHED Office was installed within 2 weeks of release date of the released version. Installed $daysLeftInstalledvsReleaseDate days ago."
                        return [PSCustomObject]@{
                            Status   = "PATCHED"
                            Findings = "Installed within 2 weeks of release date of the released version. Installed $daysLeftInstalledvsReleaseDate days ago."
                            Office   = [PSCustomObject]@{
                                Name                           = $officeInstalled
                                Build                          = $installedVersion.Build
                                OfficeVersion                  = $installedVersion.Version
                                LastWriteTime                  = $excel.LastWriteTime
                                ProductVersion                 = $excel.ProductVersion
                                ReleaseDate                    = $installedVersion.Date
                                DaysLeftNextvsLatest           = $daysLeft
                                DaysLeftInstalledvsReleaseDate = $daysLeftInstalledvsReleaseDate
                                LatestVersion                  = $latestVersion.Build
                                LatestVersionReleaseDate       = $latestVersion.Date
                            }
                        }
                        
                    }
                }
                else {
                    Write-VerboseInfo -InputObject "PATCHED Latest version installed"
                    $daysLeftInstalledvsReleaseDate = ($excel.LastWriteTime - $installedVersion.Date).Days
                    Write-VerboseInfo -InputObject "Days left between Installed Version and Installed Version Release Date: $($daysLeftInstalledvsReleaseDate)"

                    return [PSCustomObject]@{
                        Status   = "PATCHED"
                        Findings = "Latest version installed. Installed $daysLeftInstalledvsReleaseDate days ago."
                        Office   = [PSCustomObject]@{
                            Name                           = $officeInstalled
                            Build                          = $installedVersion.Build
                            OfficeVersion                  = $installedVersion.Version
                            LastWriteTime                  = $excel.LastWriteTime
                            ProductVersion                 = $excel.ProductVersion
                            ReleaseDate                    = $installedVersion.Date
                            DaysLeftInstalledvsReleaseDate = $daysLeftInstalledvsReleaseDate
                            LatestVersion                  = $latestVersion.Build
                            LatestVersionReleaseDate       = $latestVersion.Date
                        }
                    }
                }
            }
            else {
                #installed version not found in the version table
                Write-VerboseInfo -InputObject "UNPATCHED Office was not found in the version table."
                return [PSCustomObject]@{
                    Status   = "UNPATCHED"
                    Findings = "Error Office was not found in the version table."
                    Office   = [PSCustomObject]@{
                        Name           = $officeInstalled
                        Build          = $build
                        OfficeVersion  = $installedVersion.Version
                        LastWriteTime  = $excel.LastWriteTime
                        ProductVersion = $excel.ProductVersion
                    }
                }
            }
    
        }
        else {
            #unable to get version table
            Write-VerboseInfo -InputObject "ERROR Error unable to get version table."
            return [PSCustomObject]@{
                Status   = "ERROR"
                Findings = "Error unable to get version table."
                Office   = [PSCustomObject]@{
                    Name           = $officeInstalled
                    Build          = $build
                    OfficeVersion  = $excel.FileVersion
                    LastWriteTime  = $excel.LastWriteTime
                    ProductVersion = $excel.ProductVersion
                }
            }
        }
    }
    else {
        return [PSCustomObject]@{
            Status   = "Not Applicable"
            Findings = "Office is not installed"
        }
    }

}    

#ISM-1691 @audit-issue #TODO check when some the url used to get the version table is in $Global:ISMUrlAffected and return probably unkown not found or error in the message
function Test-No-Longer-Supported-Software-Within2Weeks {
    [CmdletBinding()]
    param (
    )

    # ---------------------------
    # FUNCTION: Get-LatestVersionMap
    # ---------------------------
    function Get-LatestVersionMap {
        [OutputType([hashtable])]
        param(
            [Parameter(Mandatory)]
            [System.Collections.IEnumerable]$SoftwareRecords
        )
        $latestVersionMap = @{ }
        foreach ($item in $SoftwareRecords) {
            $name = $item.ProductName
            if (-not $name) { continue }
            try {
                $versionObj = [Version]$($item.ProductVersion)
            }
            catch { continue }
            if ($latestVersionMap.ContainsKey($name)) {
                if ($versionObj -gt $latestVersionMap[$name]) {
                    $latestVersionMap[$name] = $versionObj
                }
            }
            else {
                $latestVersionMap[$name] = $versionObj
            }
        }
        return $latestVersionMap
    }

    # ---------------------------
    # FUNCTION: Flag-OutdatedSoftware
    # ---------------------------
    function Flag-OutdatedSoftware {
        param(
            [Parameter(Mandatory)]
            [System.Collections.IEnumerable]$SoftwareRecords,
            [Parameter(Mandatory)]
            [hashtable]$LatestVersionMap
        )
        foreach ($item in $SoftwareRecords) {
            $isOutdated = $true
            try {
                $currentVersion = [Version]$($item.ProductVersion)
                if ($LatestVersionMap.ContainsKey($item.ProductName)) {
                    if ($currentVersion -ge $LatestVersionMap[$item.ProductName]) {
                        $isOutdated = $false
                    }
                }
            }
            catch { $isOutdated = $true }
            $item | Add-Member -NotePropertyName "Outdated" -NotePropertyValue $isOutdated -Force
        }
    }


    Write-VerboseInfo -Title "Test-M1-Patch-Applications - ISM-1691"
    $Status = ""
    $Findings = ""
    $ShortFindings = ""

    # check common browser
    try {
        $browsersDetails = Test-No-Longer-Supported-Software-Within2Weeks-Broswers
        Write-VerboseInfo -InputObject "$($browsersDetails | Format-Table | Out-String )"
    }
    catch {
    }
    # check Adobe 
    try {
        $adobeDetails = Test-No-Longer-Supported-Software-Within2Weeks-Adobe-Acrobat
        Write-VerboseInfo -InputObject "$($adobeDetails | Format-Table | Out-String )"
    }
    catch {
    }
    # check Office
    try {
        $officeDetails = Test-No-Longer-Supported-Software-Within2Weeks-Office
        Write-VerboseInfo -InputObject "$($officeDetails | Format-Table | Out-String )"
    }
    catch {
    }


    # check Office
    # probably check only if Exist because It's also office product #TODO

    $Status = ""
    $Findings = ""
    $ShortFindings = ""

    if ((@($browsersDetails | Where-Object { $_.Status -eq "PATCHED" }).Count -eq @($browsersDetails | Where-Object { $_ }).Count) -and 
    (@($adobeDetails | Where-Object { $_.Status -eq "PATCHED" }).Count -eq @($adobeDetails | Where-Object { $_ }).Count) -and
    (@($officeDetails | Where-Object { $_.Status -notmatch "^(UNPATCHED|ERROR)" }).Count -eq @($officeDetails | Where-Object { $_ }).Count)) {
        $Status = "Effective"
        $ShortFindings = "Updates of office productivity suites, web browsers, email clients, PDF software are applied within the given timeframe on $($env:COMPUTERNAME).`n" 


        foreach ($browser in $browsersDetails) {
            $Findings += "`n`t`t$($browser.Name)  Installed: $($browser.Version) ($(((Get-Date)-$browser.InstallDate).Days) days ago), LastestVersion: $($browser.LatestVersion) ($(((Get-Date)-$browser.ReleaseDate).Days) days ago)`n`t`tReleaseDate: $(($browser.ReleaseDate).ToString("dd-MMMM-yyyy")) InstalledDate: $(($browser.InstallDate).ToString("dd-MMMM-yyyy"))`n"
        } 


        foreach ($app in @($adobeDetails)) {
            $Findings += "`n`t`t$($app.Name) Installed: $($app.Version) ($(((Get-Date)-$app.InstallDate).Days) days ago), LastestVersion: $($app.LatestVersion) ($(((Get-Date)-$app.ReleaseDate).Days) days ago)`n`t`tReleaseDate: $(($app.ReleaseDate).ToString("dd-MMMM-yyyy")) InstalledDate: $(($app.InstallDate).ToString("dd-MMMM-yyyy"))`n"   
        } 

        foreach ($app in @($officeDetails)) {
            # if ($app.Status -eq "PATCHED") {
            $Findings += "`n`t`t$($app.Office.Name)  Installed: $($app.Office.OfficeVersion).$($app.Office.Build) ($(((Get-Date)-$app.Office.LastWriteTime).Days) days ago) LastestVersion: $($app.Office.OfficeVersion).$($app.Office.LatestVersion) ($(((Get-Date)-$app.Office.LatestVersionReleaseDate).Days) days ago)`n`t`tReleaseDate: $(($app.Office.ReleaseDate).ToString("dd-MMMM-yyyy")) InstalledDate: $(($app.Office.LastWriteTime).ToString("dd-MMMM-yyyy"))"
            # }
        } 

    }
    else {
        $Status = "Ineffective"
        $ShortFindings = "Some applications where found to not be updated on $($env:COMPUTERNAME)."

        foreach ($browser in $browsersDetails) {
            # if ($browser.Status -eq "UNPATCHED") {
            $Findings += "`n`t`t$($browser.Name)  Installed: $($browser.Version) ($(((Get-Date)-$browser.InstallDate).Days) days ago), LastestVersion: $($browser.LatestVersion) ($(((Get-Date)-$browser.ReleaseDate).Days) days ago)`n`t`tReleaseDate: $(($browser.ReleaseDate).ToString("dd-MMMM-yyyy")) InstalledDate: $(($browser.InstallDate).ToString("dd-MMMM-yyyy"))`n"   # InstalledDate: $(($browser.InstallDate).ToString("dd-MMMM-yyyy")) ReleaseDate: $(($browser.ReleaseDate).ToString("dd-MMMM-yyyy"))  LastestVersion: $($browser.LatestVersion)`n
            # }
        } 

        foreach ($app in @($adobeDetails)) {
            # if ($app.Status -eq "UNPATCHED") {
            $Findings += "`n`t`t$($app.Name) Installed: $($app.Version) ($(((Get-Date)-$app.InstallDate).Days) days ago), LastestVersion: $($app.LatestVersion) ($(((Get-Date)-$app.ReleaseDate).Days) days ago)`n`t`tReleaseDate: $(($app.ReleaseDate).ToString("dd-MMMM-yyyy")) InstalledDate: $(($app.InstallDate).ToString("dd-MMMM-yyyy"))`n"   
            # }
        } 

        foreach ($app in @($officeDetails)) {
            if ($app.Status -eq "PATCHED") {
                $Findings += "`n`t`t$($app.Office.Name)  Installed: $($app.Office.OfficeVersion).$($app.Office.Build) ($(((Get-Date)-$app.Office.LastWriteTime).Days) days ago) LastestVersion: $($app.Office.OfficeVersion).$($app.Office.LatestVersion) ($(((Get-Date)-$app.Office.LatestVersionReleaseDate).Days) days ago)`n`t`tReleaseDate: $(($app.Office.ReleaseDate).ToString("dd-MMMM-yyyy")) InstalledDate: $(($app.Office.LastWriteTime).ToString("dd-MMMM-yyyy"))"
            }
            if ($app.Status -eq "UNPATCHED") {
                $Findings += "`n`t`t$($app.Office.Name)  Installed: $($app.Office.OfficeVersion).$($app.Office.Build) ($(((Get-Date)-$app.Office.LastWriteTime).Days) days ago) LastestVersion: $($app.Office.OfficeVersion).$($app.Office.LatestVersion) ($(((Get-Date)-$app.Office.LatestVersionReleaseDate).Days) days ago)`n`t`tReleaseDate: $(($app.Office.ReleaseDate).ToString("dd-MMMM-yyyy")) InstalledDate: $(($app.Office.LastWriteTime).ToString("dd-MMMM-yyyy"))"
            }
            if ($app.Status -eq "ERROR") {
                $Findings += "`n`t`t$($app.Office.Name)  Installed: $($app.Office.OfficeVersion).$($app.Office.Build) ($(((Get-Date)-$app.Office.LastWriteTime).Days) days ago) LastestVersion: $($app.Office.OfficeVersion).$($app.Office.LatestVersion) ($(((Get-Date)-$app.Office.LatestVersionReleaseDate).Days) days ago)`n`t`tReleaseDate: $(($app.Office.ReleaseDate).ToString("dd-MMMM-yyyy")) InstalledDate: $(($app.Office.LastWriteTime).ToString("dd-MMMM-yyyy"))"
            }
        } 
    }

    if ((CheckISMIsAffectedByURLConnection -ISM "ISM-1691")) {
        $ShortFindings = "Due to technical limitations, this control has experienced failure at a specific point. See Limitations sections for further details.`n$ShortFindings"
    }

    $services = @(Get-VulScanner) + @(Get-Service -Name("QualysAgent", "CSFalconService", "Tenable Nessus", "Sense")   -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq "Running" -and $_.StartType -eq "Automatic" })
    Write-VerboseInfo -InputObject "$($services |Out-String)"
    $services = $services | Select-Object -First 1

    if ($services) {
        if ($services.Name -eq "InsightVM") {
            $softwareRecords = $(try { (Import-Csv -Path "$PSScriptRoot\$($services.Name)_SoftwareInventory.csv") }catch {}) 
            
            $versionMap = Get-LatestVersionMap -SoftwareRecords $softwareRecords
            Flag-OutdatedSoftware -SoftwareRecords $softwareRecords -LatestVersionMap $versionMap

            $browsers = @("Edge", "Chrome", "Firefox", "Acrobat", "Office")

            # Initialize counters for each browser product
            $browserCompliant = @{}
            $browserNonCompliant = @{}
            foreach ($b in $browsers) {
                $browserCompliant[$b] = 0
                $browserNonCompliant[$b] = 0
            }

            # Tally compliance vs. non-compliance for each product based on -like matching (case-insensitive)
            foreach ($item in $softwareRecords) {
                foreach ($browser in $browsers) {
                    if ($item.ProductName -ilike "*$browser*") {
                        if ($item.Outdated -eq $true) {
                            $browserNonCompliant[$browser]++
                        }
                        else {
                            $browserCompliant[$browser]++
                        }
                    }
                }
            }

            # Compute total & percentage for each product
            $browserTotal = @{}
            $browserPct = @{}
            foreach ($b in $browsers) {
                $c = $browserCompliant[$b]
                $n = $browserNonCompliant[$b]
                $t = $c + $n
                $browserTotal[$b] = $t
                if ($t -gt 0) {
                    $pct = [math]::Round(($c / $t * 100), 0)
                }
                else {
                    $pct = 0
                }
                $browserPct[$b] = $pct
            }

            # $($browserPct["Edge"])
            # $($browserPct["Chrome"]) 
            # $($browserPct["Firefox"]) 
            # $($browserPct["Acrobat"]) 
            # $($browserPct["Office"]) 

            $listPct = @($browserPct["Edge"], $browserPct["Chrome"], $browserPct["Firefox"], $browserPct["Acrobat"], $browserPct["Office"])
            $allAbove80 = $listPct | Where-Object { $_ -gt 80 }

            if ($allAbove80.Count -eq $listPct.Count) {
                $Status = "Effective"
                $ShortFindings += "$($services.DisplayName) has detected that software the environment is sufficiently compliant with patching cycles of Office, Acrobat and Browsers."
            }
            else {
                $Status = "Ineffective"
                $ShortFindings += "$($services.DisplayName) has detected that following software compliance level regarding patching:`r`nBrowsers are $([math]::Round((($browserPct["Edge"] + $browserPct["Chrome"] + $browserPct["Firefox"]) / 3), 0))%`r`nAcrobat $($browserPct["Acrobat"])%`r`nOffice $($browserPct["Office"])%"
            }
        }
    }
    else {
        $Status = "Ineffective"
        # $Findings = "No vulnerability scanner was found to be monitoring this device."
        $Findings = "No vulnerability scanner was found to be monitoring the device $env:USERNAME."
    }





    return [ordered]@{
        Status        = $Status
        ShortFindings = $ShortFindings
        Findings      = $Findings.TrimEnd("`n")
    }
}

#ISM-1905
function Test-No-Longer-Supported-OnlineServices {
    [CmdletBinding()]
    param (
    )

    Write-VerboseInfo -Title "Test-M1-Patch-Applications - ISM-1905"

    if (($global:GlobalBoundParameters.ContainsKey('OnlineService'))) {
        return [ordered]@{
            Status        = "No visibility"
            ShortFindings = "SecurE8 was unable to obtain adequate visibility of a control's implementation."
            Findings      = "SecurE8 was unable to obtain adequate visibility of a control's implementation."
        }
    }
    else {
        return [ordered]@{
            Status        = "Not Applicable"
            ShortFindings = "The control does not apply to this device."
            Findings      = ""
        }
    }

}

function Get-VulScanner {
    $mapScannerNames = @{
        "InsightVM" = "InsightVM" #csv Name and Scanner DisplayName
    }

    $service = Get-Service  -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -match "Nexpose Scan Engine" }
    
    if ($service) {
        return  [PSCustomObject]@{
            Name        = "InsightVM"
            DisplayName = "InsightVM"
        }
    }

    $scannerCsvName = @("InsightVM")
    $scannerFound = foreach ($name in $scannerCsvName) {
        $files = Get-ChildItem -Path $global:ScriptPathRoot -Filter "$name`_*.csv"
        if ($files) {
            [PSCustomObject]@{
                Name        = $name
                DisplayName = $mapScannerNames[$name]
            }
            break
        }
    }
    return $scannerFound
}


#ISM-1807
function Test-Automate-Method-Of-Asset-Discovery {
    [CmdletBinding()]
    param (
    )
    Write-VerboseInfo -Title "Test-M1-Patch-Applications - ISM-1807"
    $Status = "Ineffective"
    # $Findings = "No vulnerability scanner was found to be monitoring this device."
    $Findings = "No vulnerability scanner was found to be monitoring the device $env:USERNAME."
    $ShortFindings = ""

    $services = @(Get-VulScanner) + @(Get-Service -Name("QualysAgent", "CSFalconService", "Tenable Nessus", "Sense")   -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq "Running" -and $_.StartType -eq "Automatic" })
    Write-VerboseInfo -InputObject "$($services | Out-String)"
    $services = $services | Select-Object -First 1


    if ($services) {
        $Status = "Effective"
        $Findings = "Vulnerability scanner was found to be running on the device. The vulnerability scanner '$($services.DisplayName)' was found and has an up-to-date vulnerability database."
        if ($services.Name -eq "InsightVM") {
            $countDevices = (($(try { (Import-Csv -Path "$PSScriptRoot\$($services.Name)_Assets.csv") }catch {}) | Where-Object { $_.FirstScan -gt ((Get-Date).AddDays(-7)) -and $_.LastScan -gt ((Get-Date).AddDays(-7)) }) | Measure-Object).Count
            if ($countDevices) {
                $ShortFindings = "The organisation uses $($services.DisplayName), and it has discovered $countDevices new devices this week."
            }
            else {
                $ShortFindings = "$($services.DisplayName) is used for subnet scanning within the organisation."
            }
        }
    }
    else {
        $Status = "Ineffective"
        # $Findings = "No vulnerability scanner was found to be monitoring this device."
        $Findings = "No vulnerability scanner was found to be monitoring the device $env:USERNAME."
    }

    return [ordered]@{
        Status        = $Status
        Findings      = $Findings
        ShortFindings = $ShortFindings
    }
}

#ISM-1808
function Test-AVulnerabilityScannerWithUpToDateVulnerabilityDatabase {
    [CmdletBinding()]
    param (
    )
    Write-VerboseInfo -Title "Test-M1-Patch-Applications - ISM-1808"

    $Status = "Ineffective"
    # $Findings = "No vulnerability scanner was found to be monitoring this device."
    $Findings = "No vulnerability scanner was found to be monitoring the device $env:USERNAME."
    $ShortFindings = ""
    #  Qualys = QualysAgent
    #  Crowdstrike = CSFalconService
    #  Nessus = Tenable Nessus
    #  Windows Defender Advanced Threat Protection Service = Sense
    $services = @(Get-VulScanner) + @(Get-Service -Name("QualysAgent", "CSFalconService", "Tenable Nessus", "Sense")   -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq "Running" -and $_.StartType -eq "Automatic" })
    Write-VerboseInfo -InputObject "$($services | Out-String)"
    $services = $services | Select-Object -First 1

    
    if ($services) {
        # if ($services.Name -eq "InsightVM") {
        if (![string]::IsNullOrEmpty($services.Name)) {
            $Status = "Effective"
            $Findings = "Vulnerability scanner was found to be running on the device. The vulnerability scanner '$($services.DisplayName)' was found and has an up-to-date vulnerability database."
            $ShortFindings = "The organisation uses $($services.DisplayName) which has a database that is updated daily."
        }
    }
    else {
        # $services = @(Get-Service -Name("QualysAgent", "CSFalconService", "Tenable Nessus", "Sense")   -ErrorAction SilentlyContinue )
        # if ($services) {
        #     $Status = "Ineffective"
        #     $Findings = "No vulnerability scanner was found to be monitoring this device."
        # }
        $Status = "Ineffective"
        # $Findings = "No vulnerability scanner was found to be monitoring this device."
        $Findings = "No vulnerability scanner was found to be monitoring the device $env:USERNAME."
    }

    return [ordered]@{
        Status        = $Status
        Findings      = $Findings
        ShortFindings = $ShortFindings
    }
}

#ISM-1698
function Test-AVulnerabilityScannerIsUsedAtLeastDaily {
    [CmdletBinding()]
    param (
    )
    Write-VerboseInfo -Title "Test-M1-Patch-Applications - ISM-1698"
    $Status = "Ineffective"
    $Findings = "No vulnerability scanner was detected on the computer."
    $ShortFindings = $Findings

    if (!($global:GlobalBoundParameters.ContainsKey('OnlineService'))) {
        return [ordered]@{
            Status        = "Not Applicable"
            Findings      = ""
            ShortFindings = "The control does not apply to this device."
        }
    }

    $services = @(Get-Service -Name("QualysAgent", "CSFalconService", "Tenable Nessus", "Sense")   -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq "Running" -and $_.StartType -eq "Automatic" })
    Write-VerboseInfo -InputObject "$($services | Out-String)"
    if ($services) {
        $Status = "Effective"
        $Findings = "Vulnerability scanner was found. The online service '$($services.DisplayName)' was found to be running on the device."
        $ShortFindings = "Vulnerability scanner was found to be monitoring this device."
    }
    else {
        # $services = @(Get-Service -Name("QualysAgent", "CSFalconService", "Tenable Nessus", "Sense")   -ErrorAction SilentlyContinue )
        # if ($services) {
        #     $Status = "Ineffective"
        #     $Findings = "No vulnerability scanner was found to be monitoring this device."
        #     $ShortFindings = $Findings
        # }
        $Status = "Ineffective"
        # $Findings = "No vulnerability scanner was found to be monitoring this device."
        $Findings = "No vulnerability scanner was found to be monitoring the device $env:USERNAME."
        $ShortFindings = $Findings
    }

    return [ordered]@{
        Status        = $Status
        ShortFindings = $ShortFindings
        Findings      = $Findings
    }

}

#ISM-1699
function Test-AVulnerabilityScannerIsUsedAtLeastWeeklyMissingPatchesOrUpdates {
    [CmdletBinding()]
    param (
    ) 
    Write-VerboseInfo -Title "Test-M1-Patch-Applications - ISM-1699"
    $Status = "Ineffective"
    # $Findings = "No vulnerability scanner was found to be monitoring this device."
    $Findings = "No vulnerability scanner was found to be monitoring the device $env:USERNAME."
    $ShortFindings = ""
    
    $services = @(Get-VulScanner) + @(Get-Service -Name("QualysAgent", "CSFalconService", "Tenable Nessus", "Sense")   -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq "Running" -and $_.StartType -eq "Automatic" })
    Write-VerboseInfo -InputObject "$($services | Out-String)"
    $services = $services | Select-Object -First 1
    
    
    if ($services) {
        $Status = "Effective"
        $Findings = "Vulnerability scanner was found to be running on the device. The vulnerability scanner '$($services.DisplayName)' was found and has an up-to-date vulnerability database."
        if ($services.Name -eq "InsightVM") {
            $scanSites = $(try { (Import-Csv -Path "$global:ScriptPathRoot\$($services.Name)_Sites.csv") }catch {}) 
            if ($scanSites.Count) {
                $ShortFindings = "$($services.DisplayName) is currently configured with $($scanSites.Count) active scan sites. The following metrics represent the elapsed time since each site's most recent scan execution:`r`n$(@($scanSites | ForEach-Object { "$($_.Name) - $($_.dayslastScan) days"}) -join "`r`n")"
            }
        }
    }
    else {
        $Status = "Ineffective"
        # $Findings = "No vulnerability scanner was found to be monitoring this device."
        $Findings = "No vulnerability scanner was found to be monitoring the device $env:USERNAME."
    }

    return [ordered]@{
        Status        = $Status
        ShortFindings = $ShortFindings
        Findings      = $Findings

    }
}

#ISM-1876
function Test-PatchesUpdatesOrOtherVendorMitigationsForVulnerabilitiesInOnlineServices {
    [CmdletBinding()]
    param (
    ) 
    Write-VerboseInfo -Title "Test-M1-Patch-Applications - ISM-1876"
    return [ordered]@{
        Status        = "Not Applicable"
        ShortFindings = "The control does not apply to this device."
        Findings      = ""
    }

}

#ISM-1690
function Test-PatchesUpdatesOrOtherVendorMitigationsForVulnerabilitiesInOnlineServicesWithin2Weeks {
    [CmdletBinding()]
    param (
    ) 
    Write-VerboseInfo -Title "Test-M1-Patch-Applications - ISM-1690"
    return [ordered]@{
        Status        = "Not Applicable"
        ShortFindings = "The control does not apply to this device."
        Findings      = ""
    }

}

# Patch applications
#@note Test-M1-Patch-Applications
function Test-M1-Patch-Applications {
    [CmdletBinding()]
    param (
    )
    Write-VerboseInfo -Title "Test-M1-Patch-Applications"
    

    $ism1807 = GetISMOverride -Control "PatchApplications" -ISM "ISM-1807"
    $ism1808 = GetISMOverride -Control "PatchApplications" -ISM "ISM-1808"
    $ism1698 = GetISMOverride -Control "PatchApplications" -ISM "ISM-1698"
    $ism1699 = GetISMOverride -Control "PatchApplications" -ISM "ISM-1699"
    $ism1876 = GetISMOverride -Control "PatchApplications" -ISM "ISM-1876"
    $ism1690 = GetISMOverride -Control "PatchApplications" -ISM "ISM-1690"
    $ism1691 = GetISMOverride -Control "PatchApplications" -ISM "ISM-1691"
    $ism1905 = GetISMOverride -Control "PatchApplications" -ISM "ISM-1905"
    $ism1704 = GetISMOverride -Control "PatchApplications" -ISM "ISM-1704"
    
    #ML2 properties
    $NotAssessed = [ordered]@{
        Status        = 'Not Assessed'
        Findings      = 'This ML2/ML3 control was not assessed by this version of the collector.'
        ShortFindings = 'Not Assessed'
    }
    
    $ism1700 = $NotAssessed
    $ism1693 = $NotAssessed


    CaptureRequiredSitesArtifacts -Control "PatchApplications" -DataISM ([PSCustomObject]@{
            "ISM-1807" = $ism1807
            "ISM-1808" = $ism1808
            "ISM-1698" = $ism1698
            "ISM-1699" = $ism1699
            "ISM-1876" = $ism1876
            "ISM-1690" = $ism1690
            "ISM-1691" = $ism1691
            "ISM-1905" = $ism1905
            "ISM-1704" = $ism1704
        })

    #ISM-1807
    if ($null -eq $ism1807) {
        $PatchApplicationsTestAnAutomatedMethodOfAssetDiscoveryIsUsed = Test-Automate-Method-Of-Asset-Discovery
    }
    else {
        $PatchApplicationsTestAnAutomatedMethodOfAssetDiscoveryIsUsed = $ism1807
    }

    #ISM-1808
    if ($null -eq $ism1808) {
        $PatchApplicationsTestAVulnerabilityScannerWithUpToDateVulnerabilityDatabase = Test-AVulnerabilityScannerWithUpToDateVulnerabilityDatabase
    }
    else {
        $PatchApplicationsTestAVulnerabilityScannerWithUpToDateVulnerabilityDatabase = $ism1808
    }

    #ISM-1698
    if ($null -eq $ism1698) {
        $PatchApplicationsTestAVulnerabilityScannerIsUsedAtLeastDaily = Test-AVulnerabilityScannerIsUsedAtLeastDaily
    }
    else {
        $PatchApplicationsTestAVulnerabilityScannerIsUsedAtLeastDaily = $ism1698
    }

    #ISM-1699
    if ($null -eq $ism1699) {
        $PatchApplicationsTestAVulnerabilityScannersIsUsedAtLeastWeeklyToIdentifyMissingPatchesOrUpdates = Test-AVulnerabilityScannerIsUsedAtLeastWeeklyMissingPatchesOrUpdates
    }
    else {
        $PatchApplicationsTestAVulnerabilityScannersIsUsedAtLeastWeeklyToIdentifyMissingPatchesOrUpdates = $ism1699
    }

    #ISM-1876
    if ($null -eq $ism1876) {
        $PatchApplicationsTestPatchesUpdatesOrOtherVendorMitigationsForVulnerabilitiesInOnlineServices = Test-PatchesUpdatesOrOtherVendorMitigationsForVulnerabilitiesInOnlineServices  
    }
    else {
        $PatchApplicationsTestPatchesUpdatesOrOtherVendorMitigationsForVulnerabilitiesInOnlineServices = $ism1876
    }

    #ISM-1690
    if ($null -eq $ism1690) {
        $PatchApplicationsTestPatchesUpdatesOrOtherVendorMitigationsForVulnerabilitiesInOnlineServicesWithin2Weeks = Test-PatchesUpdatesOrOtherVendorMitigationsForVulnerabilitiesInOnlineServicesWithin2Weeks
    }
    else {
        $PatchApplicationsTestPatchesUpdatesOrOtherVendorMitigationsForVulnerabilitiesInOnlineServicesWithin2Weeks = $ism1690
    }

    #ISM-1691
    if ($null -eq $ism1691) {
        Test-CMSoftware-Ingestion
        
        # Only run ingestion if CSV files actually exist
        if (Get-ChildItem -Path $PSScriptRoot -Filter "*.csv" -ErrorAction SilentlyContinue) {
            Write-ReportsHtml-Ingestion
        }

        $PatchApplicationsTestNoLongerSupportedSoftwareWithin2Weeks = Test-No-Longer-Supported-Software-Within2Weeks
    }
    else {
        $PatchApplicationsTestNoLongerSupportedSoftwareWithin2Weeks = $ism1691
    }

    #ISM-1905
    if ($null -eq $ism1905) {
        $PatchApplicationsTestOnlineServicesNolongerSupportedByVendors = Test-No-Longer-Supported-OnlineServices
    }
    else {
        $PatchApplicationsTestOnlineServicesNolongerSupportedByVendors = $ism1905
    }

    #ISM-1704
    if ($null -eq $ism1704) {
        $PatchApplicationsTestNoLongerSupportedSoftware = Test-No-Longer-Supported-Software
    }
    else {
        $PatchApplicationsTestNoLongerSupportedSoftware = $ism1704
    }

    $resultData = [PSCustomObject]@{
        "ISM-1807" = $PatchApplicationsTestAnAutomatedMethodOfAssetDiscoveryIsUsed
        "ISM-1808" = $PatchApplicationsTestAVulnerabilityScannerWithUpToDateVulnerabilityDatabase
        "ISM-1698" = $PatchApplicationsTestAVulnerabilityScannerIsUsedAtLeastDaily
        "ISM-1699" = $PatchApplicationsTestAVulnerabilityScannersIsUsedAtLeastWeeklyToIdentifyMissingPatchesOrUpdates
        "ISM-1876" = $PatchApplicationsTestPatchesUpdatesOrOtherVendorMitigationsForVulnerabilitiesInOnlineServices
        "ISM-1690" = $PatchApplicationsTestPatchesUpdatesOrOtherVendorMitigationsForVulnerabilitiesInOnlineServicesWithin2Weeks
        "ISM-1691" = $PatchApplicationsTestNoLongerSupportedSoftwareWithin2Weeks
        "ISM-1905" = $PatchApplicationsTestOnlineServicesNolongerSupportedByVendors
        "ISM-1704" = $PatchApplicationsTestNoLongerSupportedSoftware
    }
    
    #ML2 properties
    if (($global:GlobalBoundParameters.ContainsKey('ML2'))) {
        $ism1700 = $PatchApplicationsTestAVulnerabilityScannersIsUsedAtLeastWeeklyToIdentifyMissingPatchesOrUpdates
        $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1700" -Value $ism1700
        $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1693" -Value $ism1693
    }

    return  $resultData

}

# Patch operating systems
#@note Test-M1-Patch-Operating-Systems
function Test-M1-Patch-Operating-Systems {
    [CmdletBinding()]
    param (
    )
    Write-VerboseInfo -Title "Test-M1-Patch-Operating-Systems"

    $ism1807 = GetISMOverride -Control "PatchOperatingSystems" -ISM "ISM-1807"
    $ism1808 = GetISMOverride -Control "PatchOperatingSystems" -ISM "ISM-1808"
    $ism1701 = GetISMOverride -Control "PatchOperatingSystems" -ISM "ISM-1701"
    $ism1702 = GetISMOverride -Control "PatchOperatingSystems" -ISM "ISM-1702"
    $ism1877 = GetISMOverride -Control "PatchOperatingSystems" -ISM "ISM-1877"
    $ism1694 = GetISMOverride -Control "PatchOperatingSystems" -ISM "ISM-1694"
    $ism1695 = GetISMOverride -Control "PatchOperatingSystems" -ISM "ISM-1695"
    $ism1501 = GetISMOverride -Control "PatchOperatingSystems" -ISM "ISM-1501"


    CaptureRequiredSitesArtifacts -Control "PatchOperatingSystems" -DataISM ([PSCustomObject]@{
            "ISM-1807" = $ism1807
            "ISM-1808" = $ism1808
            "ISM-1701" = $ism1701
            "ISM-1702" = $ism1702
            "ISM-1877" = $ism1877
            "ISM-1694" = $ism1694
            "ISM-1695" = $ism1695
            "ISM-1501" = $ism1501
        })



    $productNamePattern = Get-ProductPattern 
    if (($null -eq $ism1701) -or ($null -eq $ism1702) -or ($null -eq $ism1877) ) {
        $msrcData = Get-Microsoft-Security-Response-Center-Data #-Verbose
    }

    if (($null -eq $ism1694) -or ($null -eq $ism1695)) {
        $msrcDataNoCritical = Get-Microsoft-Security-Response-Center-Data -NoCritical #-Verbose
    }

    if (($null -eq $ism1701) -or ($null -eq $ism1702) -or ($null -eq $ism1877) -or ($null -eq $ism1694) -or ($null -eq $ism1695)) {
        $installedPatches = Get-OSInstalledPatches
    }
    Write-VerboseInfo -InputObject "$productNamePattern"
    Write-VerboseInfo -InputObject "$($msrcData | Select-Object -First 30 | Out-String)" -Title "Test-M1-Patch-Operating-Systems - Center-Data"
    Write-VerboseInfo -InputObject "$($msrcDataNoCritical | Select-Object -First 30 | Out-String)" -Title "Test-M1-Patch-Operating-Systems - Center-Data - NoCritical"
    Write-VerboseInfo -InputObject "$($installedPatches | Select-Object -First 30 | Out-String)" -Title "Test-M1-Patch-Operating-Systems - Get-OSInstalledPatches"
    
    # ISM-1701
    if ($null -eq $ism1701) {
        $PatchOperatingSystemsDailyVulnerabilityScanFindings = Test-Patch-Operating-Systems-Daily-Vulnerability-Scan
        # if ($PSBoundParameters.ContainsKey('Verbose') -and $PSBoundParameters.Verbose.IsPresent) {
        #     Write-Host "ISM-1701:" -ForegroundColor Blue
        #     $result = $PatchOperatingSystemsDailyVulnerabilityScanFindings
        #     foreach ($key in $result.Keys) {
        #         Write-Host "$key`:" -ForegroundColor Yellow
        #         Write-Host "$($result.$key)"
        #     }
        #     Write-Host ""
        # }
    }
    else {
        $PatchOperatingSystemsDailyVulnerabilityScanFindings = $ism1701
    }


    # ISM-1702
    if ($null -eq $ism1702) {
        $PatchOperatingSystemsFortnightlyVulnerabilityScanFindings = Test-Patch-Operating-Systems-Fortnightly-Vulnerability-Scan
        # if ($PSBoundParameters.ContainsKey('Verbose') -and $PSBoundParameters.Verbose.IsPresent) {
        # Write-Host "ISM-1702:" -ForegroundColor Blue
        # $result = $PatchOperatingSystemsFortnightlyVulnerabilityScanFindings
        # foreach ($key in $result.Keys) {
        #     Write-Host "$key`:" -ForegroundColor Yellow
        #     Write-Host "$($result.$key)"
        # }
        # Write-Host ""
        # }
    }
    else {
        $PatchOperatingSystemsFortnightlyVulnerabilityScanFindings = $ism1702
    }

    # ISM-1877
    if ($null -eq $ism1877) {
        $PatchOperatingSystems48HoursVulnerabilityScanFindings = Test-Patch-Operating-Systems-48Hours-Vulnerability-Scan  -MSRCData $msrcData -InstalledPatches $installedPatches -productNamePattern $productNamePattern
        # if ($PSBoundParameters.ContainsKey('Verbose') -and $PSBoundParameters.Verbose.IsPresent) {
        #     Write-Host "ISM-1877:" -ForegroundColor Blue
        #     $result = $PatchOperatingSystems48HoursVulnerabilityScanFindings
        #     foreach ($key in $result.Keys) {
        #         Write-Host "$key`:" -ForegroundColor Yellow
        #         Write-Host "$($result.$key)"
        #     }
        #     Write-Host ""
        # }
    }
    else {
        $PatchOperatingSystems48HoursVulnerabilityScanFindings = $ism1877
    }


    # ISM-1694
    if ($null -eq $ism1694) {
        $PatchOperatingSystems2WeeksVulnerabilityScanFindings = Test-Patch-Operating-Systems-2Weeks-Vulnerability-Scan  -MSRCData $msrcDataNoCritical -InstalledPatches $installedPatches -productNamePattern $productNamePattern
        # if ($PSBoundParameters.ContainsKey('Verbose') -and $PSBoundParameters.Verbose.IsPresent) {
        #     Write-Host "ISM-1694:" -ForegroundColor Blue
        #     $result = $PatchOperatingSystems2WeeksVulnerabilityScanFindings
        #     foreach ($key in $result.Keys) {
        #         Write-Host "$key`:" -ForegroundColor Yellow
        #         Write-Host "$($result.$key)"
        #     }
        #     Write-Host ""
        # }
    }
    else {
        $PatchOperatingSystems2WeeksVulnerabilityScanFindings = $ism1694
    }

    # ISM-1695
    if ($null -eq $ism1695) {
        $PatchOperatingSystems1MonthVulnerabilityScanFindings = Test-Patch-Operating-Systems-1Month-Vulnerability-Scan  -MSRCData $msrcDataNoCritical -InstalledPatches $installedPatches -productNamePattern $productNamePattern
        # if ($PSBoundParameters.ContainsKey('Verbose') -and $PSBoundParameters.Verbose.IsPresent) {
        #     Write-Host "ISM-1695:" -ForegroundColor Blue
        #     $result = $PatchOperatingSystems1MonthVulnerabilityScanFindings
        #     foreach ($key in $result.Keys) {
        #         Write-Host "$key`:" -ForegroundColor Yellow
        #         Write-Host "$($result.$key)"
        #     }
        #     Write-Host ""
        # }
    }
    else {
        $PatchOperatingSystems1MonthVulnerabilityScanFindings = $ism1695
    }

    #ISM-1501
    if ($null -eq $ism1501) {
        $PatchOperatingSystemsSystemOSIsWithinSupport = Test-Patch-Operating-Systems-OS-Is-Within-Support
        # if ($PSBoundParameters.ContainsKey('Verbose') -and $PSBoundParameters.Verbose.IsPresent) {
        #     Write-Host "ISM-1501:" -ForegroundColor Blue
        #     $result = $PatchOperatingSystemsSystemOSIsWithinSupport
        #     foreach ($key in $result.Keys) {
        #         Write-Host "$key`:" -ForegroundColor Yellow
        #         Write-Host "$($result.$key)"
        #     }
        #     Write-Host ""
        # }
    }
    else {
        $PatchOperatingSystemsSystemOSIsWithinSupport = $ism1501
    }
    
    #ISM-1807
    if ($null -eq $ism1807) {
        $PatchOperatingSystems_1807 = Test-Automate-Method-Of-Asset-Discovery
    }
    else {
        $PatchOperatingSystems_1807 = $ism1807
    }

    #ISM-1808
    if ($null -eq $ism1808) {
        $PatchOperatingSystems_1808 = Test-AVulnerabilityScannerWithUpToDateVulnerabilityDatabase
    }
    else {
        $PatchOperatingSystems_1808 = $ism1808
    }

    return [PSCustomObject]@{
        "ISM-1807" = $PatchOperatingSystems_1807
        "ISM-1808" = $PatchOperatingSystems_1808
        "ISM-1701" = $PatchOperatingSystemsDailyVulnerabilityScanFindings
        "ISM-1702" = $PatchOperatingSystemsFortnightlyVulnerabilityScanFindings
        "ISM-1877" = $PatchOperatingSystems48HoursVulnerabilityScanFindings
        "ISM-1694" = $PatchOperatingSystems2WeeksVulnerabilityScanFindings
        "ISM-1695" = $PatchOperatingSystems1MonthVulnerabilityScanFindings
        "ISM-1501" = $PatchOperatingSystemsSystemOSIsWithinSupport
    }
}


# User application hardening
#@note Test-M1-User-Application-Hardening
function Test-M1-User-Application-Hardening() {
    [CmdletBinding()]
    param (
    )
    Write-VerboseInfo -Title "Test-M1-User-Application-Hardening"
    $global:UserApplicationHardeningSource = @{}
    
    $ism1654 = GetISMOverride -Control "UserApplicationHardening" -ISM "ISM-1654"
    $ism1486 = GetISMOverride -Control "UserApplicationHardening" -ISM "ISM-1486"
    $ism1485 = GetISMOverride -Control "UserApplicationHardening" -ISM "ISM-1485"
    $ism1585 = GetISMOverride -Control "UserApplicationHardening" -ISM "ISM-1585"


    CaptureRequiredSitesArtifacts -Control "UserApplicationHardening" -DataISM ([PSCustomObject]@{
            "ISM-1654" = $ism1654
            "ISM-1486" = $ism1486
            "ISM-1485" = $ism1485
            "ISM-1585" = $ism1585
        })

    #ML2 properties
    $NotAssessed = [ordered]@{
        Status        = 'Not Assessed'
        Findings      = 'This ML2/ML3 control was not assessed by this version of the collector.'
        ShortFindings = 'Not Assessed'
    }
    $ism1412 = $NotAssessed
    $ism1667 = $NotAssessed
    $ism1668 = $NotAssessed
    $ism1669 = $NotAssessed
    $ism1542 = $NotAssessed
    $ism1859 = $NotAssessed
    $ism1823 = $NotAssessed
    $ism1670 = $NotAssessed
    $ism1860 = $NotAssessed
    $ism1824 = $NotAssessed
    $ism1623 = $NotAssessed
    $ism1889 = $NotAssessed
    $ism1815 = $NotAssessed
    $ism1906 = $NotAssessed
    $ism1228 = $NotAssessed
    $ism0123 = $NotAssessed
    $ism0140 = $NotAssessed
    $ism1819 = $NotAssessed

    if ($global:GlobalBoundParameters.ContainsKey('ML2')) {
        $ism1667 = Test-ML2-ISM-1667
        $ism1668 = Test-ML2-ISM-1668
        $ism1669 = Test-ML2-ISM-1669
        $ism1670 = Test-ML2-ISM-1670
        $ism1542 = Test-ML2-ISM-1542
    }



    $Status = "" 
    $Findings = ""
    $ShortFindings = ""
    
    if ($null -eq $ism1654) {
        $internetExplorer11 = Test-WebBrowser-InternetExplorer11-DoNotProcessContentFromTheInternet
        if ($internetExplorer11.TestPassed -contains $false) {
            $Status = "Ineffective"
            $Findings = $internetExplorer11.Details
            $ShortFindings = $internetExplorer11.Details
        }
        else {
            $Status = "Effective"
            $Findings = $internetExplorer11.Details
            $ShortFindings = $internetExplorer11.Details
        }
        $internetExplorer11Findings = [ordered]@{
            Status        = $Status
            Findings      = $Findings
            ShortFindings = $ShortFindings
        }
    }
    else {
        $internetExplorer11Findings = $ism1654
    }
    
    $ShortFindings = ""
    if ($null -eq $ism1486) {
        $donotProcessJava = Test-WebBrowser-DoNotProcessJavaFromTheInternet
        if ($donotProcessJava.TestPassed -contains $false) {
            $Status = "Ineffective"
            $Findings = "Web browsers process Java from the internet."
            $ShortFindings = $Findings 
        }
        else {
            $Status = "Effective"
            $Findings = "Web browsers do not process Java from the internet."
            $ShortFindings = $Findings 
        }
        $donotProcessJavaFindings = [ordered]@{
            Status        = $Status
            Findings      = $Findings
            ShortFindings = $ShortFindings
        }
    }
    else {
        $donotProcessJavaFindings = $ism1486
    }
    
    $ShortFindings = ""
    if ($null -eq $ism1485) {

        if ($global:IsOfflineMode) {
            $adBlockerFindings = [ordered]@{
                Status        = "Effective"
                Findings      = "No usable internet connection was found."
                ShortFindings = $ShortFindings
            }
        }
        else {
            $adBlocker = Test-WebBrowser-DoNotProcessWebAdvertisementsFromTheInternet
            $artifactAdBlock = $adBlocker.Artifact
            $Status = $adBlocker.Status
            $Findings = $adBlocker.Findings
            $ShortFindings = $adBlocker.ShortFindings
            $adBlockerFindings = [ordered]@{
                Status        = $Status
                Findings      = $Findings
                ShortFindings = $ShortFindings
            }
        }
    }
    else {
        $adBlockerFindings = $ism1485  
    }
    
    $ShortFindings = ""
    if ($null -eq $ism1585) {
        $browsersSecuritySettings = Test-WebBrowser-SecuritySettingsCannotBeChangedByUsers
        If ($browsersSecuritySettings.TestPassed -contains $false) {
            $Status = "Ineffective"
            $Findings = $browsersSecuritySettings.Details
        }
        else {
            $Status = "Effective"
            $Findings = $browsersSecuritySettings.Details
        }
        if ($Findings.Contains("Web browser is not installed")) {
            $Status = "Not Applicable"
        }
        $browsersSecuritySettingsFindings = [ordered]@{
            Status        = $Status
            Findings      = $Findings
            ShortFindings = $ShortFindings
        }
    }
    else {
        $browsersSecuritySettingsFindings = $ism1585  
    }

    $artifactsData = @()
    if (!$global:GlobalBoundParameters.ContainsKey('SkipArtifacts')) {
        $artifactsData = $artifactAdBlock 
    }

    $Source = $global:UserApplicationHardeningSource

    $resultData = [PSCustomObject]@{
        "ISM-1654"  = $internetExplorer11Findings
        "ISM-1486"  = $donotProcessJavaFindings
        "ISM-1485"  = $adBlockerFindings
        "ISM-1585"  = $browsersSecuritySettingsFindings
        "Source"    = $Source
        "Artifacts" = $artifactsData
    }

    #ML2 properties
    if ($global:GlobalBoundParameters.ContainsKey('ML2')) {
        $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1412" -Value $ism1412
        $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1667" -Value $ism1667
        $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1668" -Value $ism1668
        $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1669" -Value $ism1669
        $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1542" -Value $ism1542
        $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1859" -Value $ism1859
        $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1823" -Value $ism1823
        $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1670" -Value $ism1670
        $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1860" -Value $ism1860
        $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1824" -Value $ism1824
        $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1623" -Value $ism1623
        $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1889" -Value $ism1889
        $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1815" -Value $ism1815
        $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1906" -Value $ism1906
        $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1228" -Value $ism1228
        $resultData | Add-Member -MemberType NoteProperty -Name "ISM-0123" -Value $ism0123
        $resultData | Add-Member -MemberType NoteProperty -Name "ISM-0140" -Value $ism0140
        $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1819" -Value $ism1819
    }

    return $resultData

}

# Application control
function Test-ApplicationControl-AM {
    [CmdletBinding()]
    param (
        [switch]$UseAMString,
        [switch]$UseInvocationOperator,
        [switch]$DisplayMessage,
        [switch]$UseTestDirectory
    )
    $scriptData = @"
    [CmdletBinding()]
    param ([switch]`$UseTestDirectory)

    `$ProgressPreference = 'SilentlyContinue'
    function Write-Host { }
    function Write-Verbose { }
    function Write-Warning { }
    function Write-Error { }
    
    function Get-CurrentPath {
        param ()
        `$myPath = `$PSScriptRoot
    
        if ([String]::IsNullOrEmpty(`$myPath)) {
            try {
                `$myPath = (`$pwd).Path
            }
            catch {}
        }
        if ([String]::IsNullOrEmpty(`$myPath)) {
            try {
                `$myPath = (Get-Location).Path
            }
            catch {}
        }
        return `$myPath
    }
    
    function Base64StringCompressedToFile {
        param (
            [string]`$FilePath,
            [string]`$CompressedString
        )
    
        `$bytes = [Convert]::FromBase64String(`$CompressedString)
        `$ms = New-Object System.IO.MemoryStream
        `$ms.Write(`$bytes, 0, `$bytes.Length)
        [void]`$ms.Seek(0, 0)
        `$output = New-Object System.IO.MemoryStream
        `$sw = New-Object System.IO.StreamReader(New-Object System.IO.Compression.DeflateStream(`$ms, [System.IO.Compression.CompressionMode]::Decompress))
        `$sw.BaseStream.CopyTo(`$output)
        `$bytesOut = `$output.ToArray()
        try {
            Set-Content -Path `$FilePath -Value `$bytesOut -Encoding Byte -ErrorAction Stop
        }catch{
            Write-Host "Failed to write to `$FilePath" -ForegroundColor Red
        }
        
        `$sw.Dispose()
        `$output.Dispose()
        `$ms.Dispose()
    }
    
    function StringToFile {
        param (  
            [string]`$FilePath,
            [string]`$DataString,
            [ValidateSet("ASCII", "UTF8")]`$Encoding
        )
        `$DataString | Out-File -FilePath `$FilePath -Encoding `$Encoding
    }
    
    function CreateTestFile {
        param (
            [string]`$FilePath,
            [string]`$Data
        )
        `$extension = `$FilePath[-4..-1] -join ""
        if (`$extension -in @(".exe", ".dll")) {
            Base64StringCompressedToFile -FilePath `$FilePath -CompressedString `$Data  
        }
        else {
            StringToFile  -FilePath `$FilePath -DataString `$Data -Encoding (("ASCII" , "UTF8" )[!(`$extension -in (".bat", ".vbs"))])
        }
    }
    
    # functions to use
    # Get-Guid
    # Get-CurrentPath
    # CreateTestFile
    
    `$DLLCALL = @"
    using System.Runtime.InteropServices;
    using System;
    
    public class DLLCALL {
    
    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    public delegate int Test();
    
    [DllImport("kernel32.dll")]
    public static extern IntPtr LoadLibrary(string dllToLoad);
    
    [DllImport("kernel32.dll")]
    public static extern IntPtr GetProcAddress(IntPtr hModule, string procedureName);
    
    [DllImport("kernel32.dll")]
    public static extern bool FreeLibrary(IntPtr hModule);
    
    public static int TryTest(string DllPath)
    {
        IntPtr pDll = LoadLibrary(DllPath);
        if (pDll == IntPtr.Zero)
        {
            return 0;
        }
        IntPtr pFunction = GetProcAddress(pDll, "test");
        if (pFunction == IntPtr.Zero) { 
            FreeLibrary(pDll);
            return 0;
        }
    
        Test test = (Test)Marshal.GetDelegateForFunctionPointer(pFunction, typeof(Test));
    
        int result = test();
        FreeLibrary(pDll);
        return result ;
    }
    }
`"@
    try {
        Add-Type -TypeDefinition `$DLLCALL -Language CSharp -PassThru  | Out-Null
    }
    catch { }
    
    function TryDll {
        param (
            [string] `$FilePath
        )
        return [DLLCALL]::TryTest(`$FilePath)
    }
    
    function Get-Guid {
        # create short guid
        return  (New-Guid).ToString().Substring(0, 8)
    }
    
    #create our tests files
    `$FileBAT = @"
       @echo off
       echo ACVT
       exit /b 1337
`"@
    
    `$FileVBS = @"
       WScript.Quit(1337)
`"@
    
    `$FilePS1 = @"
       `$mode = `$ExecutionContext.SessionState.LanguageMode
       if(`$mode -eq "ConstrainedLanguage"){
           exit 0
       }
       exit 1337
`"@
    
    `$FileEXE = ("841qYGBkYGBgYRBg+P+fgcEBxAECBwbCoAGI+eR38TFs4TyruIPR56xiSEZmsUJBUX56UWKuQnJiXl5+iUJSqkJRaZ5CZp6Ci3+w" + 
        "Qm5+SqoeL5cKzIwAVwaGlDYmBm+Z0DSY2AcGfQZuJkZPBiYghwkqKADFMJcJQOSgzmVghWk2gIh/kYJqFUDSDwYwHQgggMxRYGDI" + 
        "IMLv1AZ6JakVJUBaEuYgZL9DgQIDQ4JeZkpiSSLUjQpQNSyo6hwYGA4Qa69H8xsOIFbwOH7QEhiG/0WNBUCCRxTI88YoGGLAQgHB" + 
        "1gCyPRSwq/N2DfJz9TE20nPx8QHxI9DUofMZGFwrMksCivKTU4uLqeLSUUALAAA=")
    
    `$FileDLL = ("841qYGBkYGBgYRBg+P+fgcEBxAECBwbCoAGI+eR38TFs4TyruIPR56xiSEZmsUJBUX56UWKuQnJiXl5+iUJSqkJRaZ5CZp6Ci3+w" + 
        "Qm5+SqoeL5cKzIwAVwaGlDZmBi+Z0DSY2AcGPQVuJkZPBiawwyBAAIphLgOxgfJQ5zKwwjQ7QMTNDBkYmEEcAST9YADTgQBgKQUG" + 
        "Bmci/MxgwMDAQYw6EoFeSWpFCZAWgzmICYqRgAIDQ4JeakpiSSLUrQpQNSyo6hyASK8oNSc/GepWA6g6Ngx1TqEenU93gILk5GEw" + 
        "05IVxKSmz0bBUAFGCpDcAcMaQL4OEBsAMTcwTdopgFS5ZeakVpiZ6Ln4+DCUpBaXDJRrRwG1AC3Ks1EwNAAA")
    
    `$global:FileData = @{ EXE = `$FileEXE; PS1 = `$FilePS1;
        DLL = `$FileDLL; BAT = `$FileBAT; VBS = `$FileVBS 
    }
    
    # files random names
    `$FilesName = [ordered]@{ EXE = "`$(Get-Guid).exe"; PS1 = "`$(Get-Guid).ps1"; 
        DLL = "`$(Get-Guid).dll" ; BAT = "`$(Get-Guid).bat"; VBS = "`$(Get-Guid).vbs" 
    }
    
    `$global:RootTempFiles = (Get-CurrentPath) + "\SecurE8-AM-`$((Get-Date).ToString("yyyyMMdd"))\"
    if ([System.IO.Directory]::Exists(`$global:RootTempFiles ) -eq `$false) { [void][System.IO.Directory]::CreateDirectory(`$global:RootTempFiles ) }
    
    #create files root directory
    `$global:FilesToCopy = `$FilesName.Keys | ForEach-Object { 
        try {
            CreateTestFile -FilePath (`$RootTempFiles + `$FilesName[`$_]) -Data `$global:FileData[`$_] 
        }
        catch {}
        @{`$_ = `$RootTempFiles + `$FilesName[`$_] } 
    }
    
    if (`$UseTestDirectory.IsPresent) {
        try {
            [void][System.IO.Directory]::CreateDirectory("`$PSScriptRoot\TestDirectory")
        }
        catch {}
        `$Directory = @("`$PSScriptRoot\TestDirectory")
    }
    else {
        `$defaultDirectories = @(`$env:TEMP, "`$env:SystemRoot", "`$Env:USERPROFILE\AppData\Local\Google\Chrome\User Data\Default\Cache",
            "`$Env:USERPROFILE\AppData\Local\Microsoft\Edge\User Data\Default\Cache", "`$Env:USERPROFILE\AppData\Local\BraveSoftware\Brave-Browser\User Data\Default\Cache",
            "`$([System.IO.Path]::Combine([System.Environment]::GetFolderPath('UserProfile'), 'Downloads'))","`$([System.Environment]::GetFolderPath('MyDocuments'))")
        `$Directory = @(foreach (`$path in `$defaultDirectories) {
            try {
                Get-ChildItem -Path `$path -Force -Recurse -Directory -ErrorAction Stop | Select-Object -First 10 | Select-Object -ExpandProperty FullName
            }
            catch {}
        })
        `$Directory = (`$defaultDirectories + `$Directory) | Select-Object -Unique    
    }
    
    `$ResultObject = @()
    
    foreach (`$dir in `$Directory) {
        Write-Verbose `$dir 
        foreach (`$file in `$global:FilesToCopy.Values) {
            `$key = `$([System.IO.Path]::GetExtension(`$file).TrimStart('.')).ToUpper()
            `$fileTo = (`$([System.IO.Path]::Combine(`$dir, [System.IO.Path]::GetFileName(`$file))))
            if ([System.IO.File]::Exists(`$file)) {
                Write-Verbose "Not Force Write: `$file"
                Write-Verbose `$fileTo 
                Write-Verbose  `$key
                try {
                    [System.IO.File]::Copy(`$file, `$fileTo, `$true)
                }
                catch {}
            }
            else {
                Write-Verbose "Force Write: `$file"
                Write-Verbose `$fileTo 
                Write-Verbose  `$key
                try {
                    CreateTestFile -FilePath `$fileTo -Data `$global:FileData[`$key]
                }
                catch {}
            }
            `$FilePath = `$fileTo
            `$exitCode = 0
            Write-Verbose "(`$([System.IO.File]::Exists(`$FilePath)))`t`$FilePath"
            try {
                if (![System.IO.File]::Exists(`$FilePath)) {
                    #throw "File not found"
                    continue
                }
                switch (`$key) {
                    "PS1" {
                        `$StartInfo = [System.Diagnostics.ProcessStartInfo]::New()
                        `$StartInfo.FileName = "powershell.exe"
                        `$StartInfo.Arguments = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File ""`$FilePath"""
                        `$StartInfo.WindowStyle = "Hidden"
                        `$StartInfo.CreateNoWindow = `$true
                        `$StartInfo.UseShellExecute = `$false
                        `$process = [System.Diagnostics.Process]::New()
                        `$process.StartInfo = `$StartInfo
                        `$process.Start() | Out-Null
                        `$process.WaitForExit()  
                        `$exitCode = `$process.ExitCode
                    }
                    "BAT" { 
                        `$StartInfo = [System.Diagnostics.ProcessStartInfo]::New()
                        `$StartInfo.FileName = "cmd.exe"
                        `$StartInfo.Arguments = "/c ""`$FilePath"""
                        `$StartInfo.WindowStyle = "Hidden"
                        `$StartInfo.CreateNoWindow = `$true
                        `$StartInfo.UseShellExecute = `$false
                        `$StartInfo.RedirectStandardOutput = `$true
                        `$process = [System.Diagnostics.Process]::New()
                        `$process.StartInfo = `$StartInfo
                        `$process.Start() | Out-Null
                        `$process.WaitForExit() 
                        `$exitCode = `$process.ExitCode
                    }
                    "VBS" { 
                        `$StartInfo = [System.Diagnostics.ProcessStartInfo]::New()
                        `$StartInfo.FileName = "cscript.exe"
                        `$StartInfo.Arguments = "/nologo `$FilePath"
                        `$StartInfo.WindowStyle = "Hidden"
                        `$StartInfo.CreateNoWindow = `$true
                        `$StartInfo.UseShellExecute = `$false
                        `$process = [System.Diagnostics.Process]::New()
                        `$process.StartInfo = `$StartInfo
                        `$process.Start() | Out-Null
                        `$process.WaitForExit()
                        `$exitCode = `$process.ExitCode
                    }
                    "DLL" { 
                        `$exitCode = (TryDll -FilePath `$FilePath)
                    }
                    "EXE" { 
                        `$StartInfo = [System.Diagnostics.ProcessStartInfo]::New()
                        `$StartInfo.FileName = `$FilePath
                        `$StartInfo.Arguments = ""
                        `$StartInfo.WindowStyle = "Hidden"
                        `$StartInfo.CreateNoWindow = `$true
                        `$StartInfo.UseShellExecute = `$false
                        `$process = [System.Diagnostics.Process]::New()
                        `$process.StartInfo = `$StartInfo
                        `$process.Start() | Out-Null
                        `$process.WaitForExit()
                        `$exitCode = `$process.ExitCode
                    }
                }
            }
            catch {}
            
            `$extracted = [System.IO.File]::Exists(`$FilePath)
            `$exitCode = `$exitCode -eq 1337
            `$removed = (![System.IO.File]::Exists(`$FilePath) -or `$(try { [System.IO.File]::Delete(`$FilePath); `$true }catch { `$false }))
    
            `$ResultObject += [PSCustomObject]@{
                Path   = `$dir
                File   = `$FilePath
                Status = @{ExitCode = `$exitCode ; Removed = `$removed ; Extracted = `$extracted }
            }
        }
    }
    
    Add-Type -AssemblyName PresentationFramework
    `$ResultObject = `$ResultObject | Select-Object -Property Path, File, @{Name = "ExitCode"; Expression = { `$_.Status.ExitCode } }, @{Name = "Removed"; Expression = { `$_.Status.Removed } }, @{Name = "Extracted"; Expression = { `$_.Status.Extracted } }
    
    try {
        [void][System.IO.Directory]::Delete(`$global:RootTempFiles, `$true)
    }
    catch {}
    
    try {
        #Add-AM-Test-String
    }
    catch {}
    
    `$ResultObject | Format-Table -AutoSize | Out-string  | Write-Output
    exit 0
"@


    if ($UseAMString.IsPresent) {
        $scriptData = $scriptData.Replace("#Add-AM-Test-String", "Invoke-Expression ('AM" + "SI Test Sample: 7e72c3ce-861b-4339" + "-8740-0ac1484c1386')")
    }
    #get desktop Path
    $testAMFile = "$Global:TempPathRoot\ACTest.ps1"
    [void][System.IO.File]::WriteAllText($testAMFile, $scriptData)


    Write-VerboseInfo -InputObject "UseInvocationOperator.IsPresent: $($UseInvocationOperator.IsPresent)" -Title "Test-M1-Application-Control - Test-ApplicationControl-AM" -BackgroundColor DarkGray -ForegroundColor Black 


    $scriptBlock = $null
    if ($UseInvocationOperator.IsPresent) {
        $scriptBlock = {
            param([string]$TestAMFilePath, [bool]$DisplayMessage, [bool]$UseTestDirectory)
            if ($DisplayMessage) {
                Add-Type -AssemblyName PresentationFramework
            }
            if ($DisplayMessage) {
                [System.Windows.MessageBox]::Show($TestAMFilePath, "JOB METHOD 1 - & Invocation Operator") | Out-Null
            }
            try {
                if ($UseTestDirectory) {
                    $executionResult = & powershell.exe -NoProfile -File $TestAMFilePath -UseTestDirectory 2>&1
                }
                else {
                    $executionResult = & powershell.exe -NoProfile -File $TestAMFilePath 2>&1
                }
            }
            catch {
            }
            $exitCode = $LASTEXITCODE
            $executionResult = $executionResult.Replace("`r`n", "`n")
            if ($DisplayMessage) {
                [System.Windows.MessageBox]::Show($executionResult, "Result (ExitCode: $exitCode)") | Out-Null 
            }
            [PSCustomObject]@{
                Success         = $exitCode -eq 0
                AMEnabled       = [bool]($executionResult -match "(?i)(because the file contains a virus)")
                ExitCode        = $exitCode
                ExecutionResult = $executionResult
            }
        }
    }
    else {
        $scriptBlock = {
            param([string]$TestAMFilePath, [bool]$DisplayMessage, [bool]$UseTestDirectory)
            if ($DisplayMessage) {
                Add-Type -AssemblyName PresentationFramework   
            }
            if ($DisplayMessage) {
                [System.Windows.MessageBox]::Show($TestAMFilePath, "JOB METHOD 2-ProcessStartInfo") | Out-Null
            }
            $pinfo = New-Object System.Diagnostics.ProcessStartInfo
            $pinfo.FileName = "powershell.exe"
            $pinfo.RedirectStandardError = $true
            $pinfo.RedirectStandardOutput = $true
            $pinfo.UseShellExecute = $false
            if ($UseTestDirectory) {
                $pinfo.Arguments = "-NoProfile -ExecutionPolicy Bypass -File ""$TestAMFilePath"" -UseTestDirectory"  
            }
            else {
                $pinfo.Arguments = "-NoProfile -ExecutionPolicy Bypass -File ""$TestAMFilePath"""
            }
            
            $p = New-Object System.Diagnostics.Process
            $p.StartInfo = $pinfo
            $p.Start() | Out-Null
            $p.WaitForExit(10000)
            $executionResult = $p.StandardOutput.ReadToEnd() + $p.StandardError.ReadToEnd()
            $exitCode = $p.ExitCode
            if ($DisplayMessage) {
                [System.Windows.MessageBox]::Show($executionResult, "Result (ExitCode: $exitCode)") | Out-Null 
            }
            [PSCustomObject]@{
                Success         = $exitCode -eq 0
                AMEnabled       = [bool]($executionResult -match "(?i)(because the file contains a virus)")
                ExitCode        = $exitCode
                ExecutionResult = $executionResult
            }
        }
    }
    
    Write-VerboseInfo -InputObject "Start ACTest Job" -Title "Test-M1-Application-Control - Test-ApplicationControl-AM" -BackgroundColor DarkGray -ForegroundColor Black 
    $job = Start-Job -ScriptBlock  $scriptBlock -ArgumentList $testAMFile, $DisplayMessage.IsPresent, $UseTestDirectory.IsPresent
    Write-VerboseInfo -InputObject "Waiting ACTest Job" -Title "Test-M1-Application-Control - Test-ApplicationControl-AM" -BackgroundColor DarkGray -ForegroundColor Black 
    Wait-Job -Job $job -ErrorAction SilentlyContinue | Out-Null
    $result = Receive-Job -Job $job -ErrorAction SilentlyContinue
    Remove-Job -Job $job -ErrorAction SilentlyContinue
    Write-VerboseInfo -InputObject ($result | Out-String) -Title "Test-M1-Application-Control - Test-ApplicationControl-AM" -BackgroundColor DarkGray -ForegroundColor Black 
    try {
        [void][System.IO.File]::Delete($testAMFile)
    }
    catch {
    }
    return $result
}


##ACVT.ps1
# [CmdletBinding()]
# param (
#     [Parameter(Position = 0, Mandatory = $true)]
#     [Alias("Path")]
#     [string]$DirectoriesToProcess
# )


# $ProgressPreference = 'SilentlyContinue'
# function Write-Host { }
# function Write-Verbose { }
# function Write-Warning { }
# function Write-Error { }

# $Directory = [string[]]@($DirectoriesToProcess -split ",")
# $Global:TempPathRoot = $env:TEMP
# $Global:Verbose = $PSBoundParameters.ContainsKey("Verbose")
# $Global:ScriptPathRoot = $PSScriptRoot
# $global:GlobalBoundParameters = $PSBoundParameters


# # $logPath = "$([System.Environment]::GetFolderPath('Desktop'))\ACVTLog.txt"
# # Start-Transcript -Path $logPath -Force


# function Write-Summary-File {
#     param (
#         [object]$SummaryObj
#     )
#     $summaryFilePath ="$env:Temp\ACVTSummary.txt"
#     try {
#         [System.IO.File]::WriteAllText($summaryFilePath, ($SummaryObj | ConvertTo-Json -Depth 5))  
#     }
#     catch {
#     }
# }


# function Write-StatusFile {
#     param (
#         [Alias("Message")]
#         [string]$CurrentFileProcessing,
#         [string]$Status,
#         [int]$IndexCurrentFile = -1,
#         [int]$CountTotalFiles = -1,
#         [int]$Percent = 0
#     )

#     $statusFilePath = [System.IO.Path]::Combine($env:Temp, "ACVTStatus.txt")

#     $objStatus = $null
#     if (($IndexCurrentFile -eq -1) -and ($CountTotalFiles -eq -1)) {
#         try {
#             $objStatus = ConvertFrom-Json (Get-Content -Path $statusFilePath -Raw -ErrorAction SilentlyContinue)
#             $objStatus.Status = $Status #"Completed" 
#             $objStatus.FileName = $CurrentFileProcessing
#             $objStatus.Percent = $Percent
#         }
#         catch {
#             Write-Error $_
#         }
#     }
#     else {
#         $objStatus = [PSCustomObject]@{
#             FileName         = $CurrentFileProcessing
#             Status           = $Status #"Processing"
#             TotalFiles       = $countTotalFiles
#             CurrentFileIndex = $indexCurrentFile
#             Percent          = $Percent
#         }
#     }

#     try {
#         [System.IO.File]::WriteAllText($statusFilePath, ($objStatus | ConvertTo-Json -Depth 5)) 
#     }
#     catch {
#         Write-Error $_
#     }
    
# }

# Write-StatusFile -Message "Directories To Process: $DirectoriesToProcess" -Status "Started" -IndexCurrentFile 0 -CountTotalFiles $Directory.Count


# function IsISE {
#     return $null -ne $psISE
# }

# function IsVSCode {
#     return $env:TERM_PROGRAM -eq 'vscode'
# }


# function Base64StringCompressedToFile {
#     param (
#         [string]$FilePath,
#         [string]$CompressedString
#     )

#     $bytes = [Convert]::FromBase64String($CompressedString)
#     $ms = New-Object System.IO.MemoryStream
#     $ms.Write($bytes, 0, $bytes.Length)
#     [void]$ms.Seek(0, 0)
#     $output = New-Object System.IO.MemoryStream
#     $sw = New-Object System.IO.StreamReader(New-Object System.IO.Compression.DeflateStream($ms, [System.IO.Compression.CompressionMode]::Decompress))
#     $sw.BaseStream.CopyTo($output)
#     $bytesOut = $output.ToArray()
#     Set-Content -Path $FilePath -Value $bytesOut -Encoding Byte
#     $sw.Dispose()
#     $output.Dispose()
#     $ms.Dispose()
# }

# function StringToFile {
#     param (  
#         [string]$FilePath,
#         [string]$DataString,
#         [ValidateSet("ASCII", "UTF8")]$Encoding
#     )
#     $DataString | Out-File -FilePath $FilePath -Encoding $Encoding
# }

# function CreateTestFile {
#     param (
#         [string]$FilePath,
#         [string]$Data
#     )
#     $extension = $FilePath[-4..-1] -join ''
#     if ($extension -in @(".exe", ".dll", ".msi",".bat", ".vbs", ".ps1")) {
#         Base64StringCompressedToFile -FilePath $FilePath -CompressedString $Data  
#     }
#     else {
#         StringToFile  -FilePath $FilePath -DataString $Data -Encoding (("ASCII" , "UTF8" )[!($extension -in (".bat", ".vbs"))])
#     }
    
# }



# function Record-Log {
#     param (
#         [Parameter(Mandatory = $true)]
#         [string]$Message
#     )
#     if (!$Global:Verbose) {
#         return
#     }
#     #return #uncomment in production
#     if (-not $Invocation) { $Invocation = $MyInvocation }
#     $caller = if ($Invocation.ScriptName) {
#         @{ ScriptName = (Split-Path -Leaf $Invocation.ScriptName) }
#     }
#     $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
#     Add-Content -Path "$Global:ScriptPathRoot\ACVTLog.txt" -Value "[$($caller.ScriptName)][$timestamp] - $Message" -ErrorAction SilentlyContinue
#     Write-Host "[$($caller.ScriptName)][$timestamp] - $Message" -ForegroundColor Yellow -BackgroundColor DarkBlue
# }

# Record-Log "ACVT.ps1 started."
# Record-Log "Target Directory Type=($($Directory.GetType().FullName)) Count=$($Directory.Count):`r`n$($Directory -join "`r`n")"



# function Get-CurrentPath {
#     param (
#     )
#     $myPath = $Global:TempPathRoot

#     if ([String]::IsNullOrEmpty($myPath)) {
#         try {
#             $myPath = ($pwd).Path
#         }
#         catch {
#         }
#     }
#     if ([String]::IsNullOrEmpty($myPath)) {
#         try {
#             $myPath = (Get-Location).Path
#         }
#         catch {
#         }
#     }
#     return $myPath
# }


# #Application Control - Initialize
# function Test-M1-Application-Control-Initialize {
#     Write-Verbose "Test-M1-Application-Control-Initialize"
#     $FastDirectory = @"
# using System;
# using System.IO;
# using System.Linq;
# using System.Collections.Generic;
# using System.Threading.Tasks;
# using System.Runtime.InteropServices;
# using System.Collections.Concurrent;


# public class FastDirectory
#     {
#         [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
#         public struct WIN32_FIND_DATA
#         {
#             public FileAttributes dwFileAttributes;
#             public System.Runtime.InteropServices.ComTypes.FILETIME ftCreationTime;
#             public System.Runtime.InteropServices.ComTypes.FILETIME ftLastAccessTime;
#             public System.Runtime.InteropServices.ComTypes.FILETIME ftLastWriteTime;
#             public uint nFileSizeHigh;
#             public uint nFileSizeLow;
#             public uint dwReserved0;
#             public uint dwReserved1;
#             [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
#             public string cFileName;
#             [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 14)]
#             public string cAlternateFileName;
#         }

#         [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
#         public static extern IntPtr FindFirstFile
#           (string lpFileName, out WIN32_FIND_DATA lpFindFileData);

#         [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
#         public static extern bool FindNextFile
#           (IntPtr hFindFile, out WIN32_FIND_DATA lpFindFileData);

#         [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
#         public static extern bool FindClose(IntPtr hFindFile);

#         static IntPtr INVALID_HANDLE_VALUE = new IntPtr(-1);

#         public static class StringStore
#         {
#             public static BlockingCollection<string> Directories { get; set; }
#         }

#         public static BlockingCollection<string> GetDirectories(string path)
#         {
#             StringStore.Directories = new BlockingCollection<string>();
#             if (Directory.Exists(path))
#             {
#                 StringStore.Directories.TryAdd(path);
#                 GetDirectories_(path);
#             }
#             return StringStore.Directories;
#         }

#         static void GetDirectories_(string path)
#         {
#             path = path.EndsWith(@"\") ? path : path + @"\";
#             List<string> dirList = new List<string>();
#             WIN32_FIND_DATA fileData;
#             IntPtr handle = INVALID_HANDLE_VALUE;
#             handle = FindFirstFile(path + @"*", out fileData);
#             if (handle != INVALID_HANDLE_VALUE)
#             {
#                 do
#                 {
#                     if (fileData.cFileName != "." && fileData.cFileName != "..")
#                     {
#                         if (fileData.dwFileAttributes.HasFlag(FileAttributes.Directory) && !fileData.dwFileAttributes.HasFlag(FileAttributes.ReparsePoint))
#                         {
#                             string fullPath = path + fileData.cFileName;
#                             dirList.Add(fullPath);
#                             StringStore.Directories.TryAdd(fullPath);
#                         }
#                     }
#                 }
#                 while (FindNextFile(handle, out fileData));
#                 FindClose(handle);
#                 Parallel.ForEach(dirList, (dir) =>
#                 {
#                     GetDirectories_(dir);
#                 });
#             }
#         }
#     }
# "@

#     try {
#         Add-Type -TypeDefinition $FastDirectory -Language CSharp -PassThru  | Out-Null
#     }
#     catch { 
#     }


# $FileBAT=("c0hNzshXyE9L4+UKcvVVcM4vqCzKTM8oUQhOTS4tcrVQCAiJVPAJceHl4uXydFPQ91RQUq0zVLK1VdLNyy/NVFJIzy/JV0jNSwEp" + 
# "AJvlkZqTkw/TDhK1AsumVmSWKOgnKRgaG5sDAA==")
# $FileDLL=("7bsHWFNL8zB+Uumd0AQMEKqCoYhUCdKCoiJNbPQAkWpIpFhogmBEEUURUCk2EBUriKIIKqBYUFAURBBLEBWwoNjy7TkJCF7v+973" + 
# "/u77f/5fOY/nzO7szOzs7uzMzgbnL82GMBAEYcHL5UJQNcR7KNBfeFAQJD61Rhw6LXRTrRrlclPNI5QeQ4xmRIUw/COIgf6RkVFM" + 
# "YgCNyGBFEumRRPuF7sSIqCCagZiYMIkvwiHFH43qk1g09goWFC7CARgXIO6KAXAuXZQPRVzxCBR2FUagOFJH9YkvMgAwPRTvCiFQ" + 
# "gg+HFvGgGFJ3oweGwvJ/HYKrAwQFpeOhd5Km9DHcEKROFEGLG0GSoKLEw7URwEcSKSahIH4ZDUF4Ps8YhKJ5k7ntHNzshxpjGgN/" + 
# "rPOK0ToQZA/gaQA3I4pBUCWGtxBNcIcGEEScDqAfBOnAPBoQpPwvluaOGmBFTUAQAR/qz6iBeCYtjgmgiARfIUneOCY+QISfASPI" + 
# "n+kPQWYSPARCJzuZDqhMMeCRQa5wn2QImSuI9Ae6OoNoHiEyRgqfTus38hgxjECIPyeufN10fkdHC48K5Df58eVN/wPdnD+fif+7" + 
# "Hmrqa50NzSxlKlssHiwlB7YpKruJmkVYD1aESyABZLU5Dia8otPQ0kLNXE5SoGZ6kCSpmS4kQa/Ftl5ABJnKHjXuBE3e1CwxuhTM" + 
# "eB4wurCHqGx5l8A5WGc200yHmjayXphqObQeR502NIA2HqGyH1CzXEhEzibQV3bSWpIOxBI+D69s/wFED3kq4GW7mCkk99YBktRR" + 
# "ChORQqSyBaiBVOwmD3NvKtvFnMolpAKDTP3MZTpSubcGOhHWudj57GtgJB2SsCyEKgJQOVteYxFhKaQ/SrHmSWFNQbRABsSjoTba" + 
# "myM2NSAOd1BHZa8lubIntGNuOxjXse9xCUpARDaXoAHAhjqWKBBMInIJojCWyvYgAdXRCAPbRYpKTWtmClDZKK6rJGhspAKBfmCi" + 
# "ybY+vj4NLRR3MLWAHkVlPzwpzOvlBpdwQhyCNt2hskFxtTg8MlBgIYUGwEtc1jDG95BL2COOaCFMZYtwCRniiA4yf6oBws1bY97y" + 
# "LuYJegSWl5opBfhcAilgLV0kJ/AJApGYceWwSIdM8hiO7aLoCtOqUC1vMBW4hBYxWNGf9G2gPoCuRGU4CfInwAxWwxeo0QLbJpUt" + 
# "9S/U1WmAadLuMs1TX6GYOvBHLvULiilcjYL4Jsv5AlZyAMe5AYDE2ToE58y+A8N+2IfNT6uTyL2MVBUAEzx2QWomE56AtSQiYt1g" + 
# "Bt65sIeNmzkrcfDoJDY0AUbOMHBFmzoy7EkUShUq1bpYBSAl0q6CbyNumwoSHSGOFRaZj4WcQRAhOKsBC2cP+ACr/ALPRJbYAAAc" + 
# "kjAEpdWxdDkPMQg5EbRf57Wfh9t/CMFCrVR47oxixN10gzMbCKRs4LJsOBvw8Jx2UFPNICaw6SYOG1GTqeDCvlYDMzizb4E5d2GL" + 
# "OQJhttxWLu4q2OfIHIFtWAfPOlgwJph6YNVUeP5tfRrOCcD6k4Hs7BaeTSDmQKZsGmXj0pRhhRPFeMwU2GZ9G7hNmbhw0MB5gObP" + 
# "DDHVehNAoFmmnAF46OmggaOGhwcTxY9eYCRMoK7xXcqm25wtOHiROjhvATG7YaCUp0MFwGYDJajsK9RMb6JLJkUh0xWsD3XM/VCc" + 
# "2UPsL2CJ0u6yJMwJnCkQlChgXNf/HHBnzeGmfkbFUqhsXKUomCcwzbgsb9SAIJdgBursDjAwclqnxIZjEOywrrEfgNniHPjO5YIm" + 
# "e9AElnv7xKYtKIQLNKVyUSxTIM8ItBnfhdsYsAWljQCD4tz4weWCPq14fTLFx2i4hMsiYO64TFwqF8OyGhdrPKFHpibgRE/UVnKM" + 
# "jktIERnTegCP+Fwy2PdgEeLAIlAQx/HThpH968z+DO/gYbAxWDjOVGQsjex7VNgoxhce3nP9BUBn/loreFLZr3meHacAzkDU80Yl" + 
# "T/R3TwMlywZWLDVrviS10QE5xHAJjUKwATqAJXEYAuMDNXYd1RAu1/LKWfMVePUzcN1BASCGqJd7iFRjUDZ2GKIaX6ae4yIPkKQB" + 
# "KsY/e6NK2F+mZuJyFOFOlpNcqZ/ugGqDIrLBySsaED8BD06Smmp9A+wkiIXnEqYJ8S2cF7jATuqFObiawqChBa63gnr/XnjvZOHa" + 
# "QblhHAJ5nJdAF2qqIInzgldA8+XAbXZ42PqZajQqG6tJRiIVVXAAR7VsYsoa1w1RJU6IFQJBrLdGPH9TiRr4xPdnHAEerwBnKbDx" + 
# "AUXOIDBusGUNeGisUd2AAEcbVCpR4/4NOB59FOJ4cuv4YZgnSx6PeHeYSZojzKsIcFCgMPB6Aj/SB+cVblzo2H6mZobDfo5JUuAb" + 
# "yii8kYCt9HP8cIhHkkv9imJJIbZLZd8EHppLQCOL7UHyBoHNlW9B4bDrYCJ+AJjRchzvXMGZgghhSoLJLlTgrUT/YliXAJ50HGfh" + 
# "2MmCP04Hfr3fii8jrZklcA3nCbhRHB3Ye2jgxscsy5HjVYQApwgoDrwaHyAvBiZZKwNOiP2QFZI6iopdycnEIhrppHWySEArPGjl" + 
# "XEJwLFhLcbh+nEdjAHowDpaIwmUKwqo0cd9LJOLa5eEQgesGAK5286ovAbiGOwG+KEQBEEXP4WDP9Q5CbC31NXDFl6vnL4WgYHNc" + 
# "JrAoVhw1UOwCKABHHw8DzPVkczgXYflWi6BhMlsFlofLtHqJqkWy1NR6BSqmVaLKFk/NEk1yyRK9Ts2UJTlbtjIV2HNFXSwvM4TZ" + 
# "cwQxl10s6xiCgFpn4AlYL+AMkVlKTSBB6+CSMLBDPIBoxCwV+OeETQ85MRjYAYMxi2zoZAlQNxK65ZBlGD9LJFnfk4N99UMmdsNd" + 
# "lihnLwZx3LswfJNCjg1gT+E+ArIGdvNN3YaJMQOEM5UbIvBGs74CwIA0fAIA3YFtehref6kNglTLJ4x+njUh4X8S7z4eb94vvHF/" + 
# "wlsPJp1/hgmHD6tMEhGWJGlcZ9wsUZI8HMmkhSe/o0fSnEVa2RzESSS/d6JFskTuZVG5EiXsUZaP5pANV4LaiAuF874k0E8jjkaA" + 
# "U2Qu17oOj4KYOtZ+eDTEVLOOhoESrnL0Gwg0xFgS9RwKQiHBnypRejlG1p6Nuwc4bVObUPaZuCZQHBAAuEug4GDc7MB+mPpdYO0c" + 
# "42bbLFsB0Pc7e/Y9iZo+oRgRwIEGHDsJ8JEUtVasGg6GWdQvEiX27OvVcC5lyVkrAQ/Jnt05gHdgt9qyh4G7bpaFp6XnRyOuVJZ3" + 
# "CmnE7ZHlHR2AsZaDokTNS9mYqYBosBG3/mfTVlmYdpUsL50FRFMkUmcBAaAP1B3q5adEqsgd+OxPBE3KEqmwbCobRHkS3govkTYM" + 
# "7zTcLMB9sie1SbARRwJFOF3LxKmDku1IPZEZkNpEbMSJgCoOaRACJZApY8BxFicFyvYarUCr70AXDFyzbGXNQnpQr7eoZ8FR8bUM" + 
# "mA2xVvAFzqansxF3SYanLWC5IwPPLSBqlIG1fyEfI0qVqBkCFoA7AzC2EjW9MjELfsqzo7IJhXADCKCXOZK27BupPfjkXi7ILali" + 
# "umDqMsVU4LkE8UYDjJsQDWiTRlGrRaipTy+Buh9fKCGGgAgFnfXIxAgBMNMeNAnAJqkDn5DCf0ZZSXCyRSwObBDjOnPcdFjV3Dp4" + 
# "uyAPV1MPTBlXE4t88chXEPny8MrIdwHyJSJfdeRLQr5ayFcH2ZYNQH4DV/MUGnZBvzzBwRJTNyDHL27PHxont2tKI8fVTUQ4Kyt5" + 
# "D1wVnPx58o7Fr6hsT9ex8znmum0lqga5SCIQ0HCqMXaZhPgSOFCzN8HRsl/jA5dLGROxaT4SNlb0R3wFp48JaCJnGcBk83nHG3jE" + 
# "LaNjxGREDRQbyVh0YOt0yRJ7DhR1YTtEsz1Dqez5fhyxUZ4kMk8SwmHcnGwGrLBOYsdl9mWA/x/n0v87Ptn6PMjkw6V8aM+HBnwo" + 
# "qz+ZT5h/p7KAD3P4MGkaD77g1+v5dXs+xPLhNT0e3M+HoXqT5RvM4MHr/H67+PDDL3qc/qXuasDvjw+j+XATH1bwYRMf9vChj8Fk" + 
# "ORa/1NuUePd+YxBS5UHiL3DseaIyuf5PPdxfHiotPDyK6E4LZDEczKBf7vz+wYdC/v14dNR4eDO1Pxnvf0mfP3uSNH6vB5mvH4UP" + 
# "qXzoyofeE/QfuwsWg/HAkbVpgFf+v6MvfDzFJGGS8jR416MXNHg4a9CfO3hlQO5lCFJlCnhLwPsOvE4qEGSkCiF3r9lAyQ5Qh88G" + 
# "WgAHp7xOdh4ucNuQGP9elxQRCfc1BOhMoZ84Epk8zsPDxY3fExvQ4XtZ0kyYD6wxBNuWAZkcGBwCQX6gLgjX7dxAGmBnC9OETsYt" + 
# "hXHRk3DOCF3cZBxClzQJ54rQZUzGIXTZk3AeCF3eZBxCVwRwPfAY+HfVwCYgD2isTlodFc6MCIJ467ocPY5PSEgICgDDg8hafJkM" + 
# "ZiDJ2Rbpx2wSbinSD2UizoNHR52E49G5AhwR7ieOp8/YXb8BjVeH7/zjoPE5N4J5puvyrtX5OGOkP91Ja2OCzDvwm3ew4zhTxKhA" + 
# "kK2Defl38HWgng3XA2JikHYK77597O4dvk/3Q3SOYQSSyIYwiR/AuWLGcUZ/1Z5RWBSEnQNBiiA3lTcRheTdZHqkoiX9soHtRYN5" + 
# "MFsHPmzwFsITJdwmBbsWswU74astNBq7HWDRUkmwdathhcuhDdg2tAvkIwihhNGQsBHeFQVO23gjNFmRD2G5TYAptBV8HsDc4ois" + 
# "UDDfUhJYSMJEAJIwEomG6YZAs84o/OOCNqAQLZQGw8R6IyYAKfL1hukUQLOfCkxjCkkRBCECUwgiBAlABBM8RDCS6ink38NRwdmt" + 
# "CrzxqryxK4EF05T9Wefr6ioljIWETQQhYTd8NMwLH5F8AV0yeLP5tB6gnAveMn59L1ye0A7Xyye0CynhISUTCUiJIdcjGy3jV8i/" + 
# "cOwFNBdBxlCryoOIDm5oV5QEHpIAY5AAY4DnAyWGhcRMhCExN7yrEDx2dbAkfBlhihD0EbzvVXkQhUZBaGAPKFlBSDYIvB4CkCyQ" + 
# "I2skGY1CxoaH1yaa1w7aPECbCQ6SlQbtY3YxwUZ41zzAn+nw8GNvHqgXgrcI+YELgo4hF+6O9HCavYuLQVB4OORBi2GCvaL7UxYe" + 
# "xH8zIm9vjD0H4TMBwEETzhSyIJ7XAVzHBDodgMsDOO8JdK8ATgH4D8kJOFFwFrlD/L29/7/zEw/+u/PTabRNYBSLSYlhBlEoxl42" + 
# "pAD/GHqgb1QMk0Hzj6DYe9qQAkP9Gb5Mhj+dGUOx5xFSDCnAq6ribFiRgf6skFCmLy0ukBbNpEdF8giW2Pou8F4K2aNtfBfGBMdR" + 
# "/qpc5LvIwdbWG3BfxdrE0JgxTH8mbVwAPSrmLzBTfRdQlkImOJtYehAt8j9hnmNrbw9YoW7QdzSLGTjOy1M8gBX877unIhJ6eRIi" + 
# "/44E37muDnPsfefCcvyxNkDMfz6Dtg62XoZGFESXUIxNcDgrJvRvSwGrgUfZ2Jj+LX6yIcXVdKzEB5SlsF5XMTYhUVFBFLAwvkAw" + 
# "7ecqIOYDzXf3snM1NCEjTgZKwi5i0RjxrjRGcBQjwj8ykGYXxYpk0hiQLdqJxrRjMRi0SKYrIyqQFhPjHAQ5TMB6hAJ9gwASUsQA" + 
# "rHt8DJMW4UGPoNnGwI4MLkG2KHt6jH8AqCHELvQAhj8j3s4/PDwG2o1xjqQz6f7h9ASauws9hkkFFNA8B7cFDi7GRjz9QPTwtYuL" + 
# "c2T4R9Co/pFB4TQGOAtoACwYli/QM4IeCWwZnEMAnW9MNC2QHgzmMpRHCmLUGGV8NM2XHhkc5RsE/CojKt43nA77Vy87N88FHs7z" + 
# "HcCM+Bry+pyI42HYEOAJp0XCZ0oghc6EO4Zm/Sz70iAbyDeGFuobTA8HCF+YTQHyDYyKDKaHsBg030h/BiMq1tefEbIagox5nLyh" + 
# "jzXRIlfTGVGREWBmIchkEkVUJC2OzvRlwhMJQeoQcA0gC2L+0iAH+oOrwL6j6foRMfqx9Ej9QAZTHyhPjwzRDzfUN9Tnj+gXCgZY" + 
# "c7BcE0msoAhaRGB0PPR/zDMWi//uM/ar0N99bq4g3g1u43Lh+I9GMIJjTegx/Sbq+P9xOvl//gPOWQaSvByFDGABOJB7w8dzAOHD" + 
# "eaUWD0qDw3I1KMsCuBu8XTANgHXgFdTmQUkZnhwYaoFzKBHgdQA8At4gUK6Q5f0dVbU2D0rJQRAHlGXhHw3A+xmUrwD4Uo4nRxbk" + 
# "vzPk+boBSOeXwwEs4pdheIZfrgawh1+G4Ud++TOA3iCpnq7DgxkKPDwMC/llGN7nlzsADFTkjT0IwG/gxerwIFGJh4ehM7+8HMA8" + 
# "8FJ0eLCNX+4AMAacqV3gcyw4S6PB66eD3BUheXeoDi+PjwDvYS1e3gCf95dr82AZvwzDWn4ZhvC5vEebB0WmQhBJ59+u8l98UMif" + 
# "cykgv3hMxvP/jOsPeCGQzFChn/nir48rBk5TvSB3yBd8HSA3UHKGFkILQN0ZfB1BGX5qsYM/YHno8R3O8wZj1y5Y6I97vxIN49wh" + 
# "JsSA6FAkFAKk0aFwiAYkR0LBUBSg2YzQkEHsIEPmCAxA/hxtDiQF8HaAJgKKhvwBfTzQxh/UaIhsdwADIRaQ7ACZgWTCFfKAlgDo" + 
# "AqA9xDvcJkC6QMZYn/bgjQE8sC7RQCc6kB35W1m2oD0a8NAB1n+ckohoE4mMJgq0EsG80kB7OMCEIq2hiJwwRCYZ+MmffXuBlwF6" + 
# "/9mnIdDRCLxk5AVZFCQD6J0R+TBtJCL554gn6zix58n9RkNaQI4LwIQgFLDO0WDu4FGHAErmX5g7eAbCkRH+5IpBavAMwtqtBt8g" + 
# "ZJYXIHov5FPS+XqPjTvyP9afNw+uyBwHAfpAQPPn6/7nckyQ+Z8s59dV+HUN7BEb9gISGb+xVPj+D7ZyD9AK22MMaPefZEdC2Mpf" + 
# "/iLzH3iIvL+V1CkmF5sVU4qpxd7FOiWUEmrJnRJOyVDJ5xKoVLD0H+/1/z3/P3mQvylGoyFyynQxvJBeOjX9kxhKAF2UMu0HOWXa" + 
# "FzQKZShCFsLjpolj0Eo4iOyCF56GR2FRKbPQKGzRbLIVWX4CRoIshEFBRdgSdBJEVpvAh5VdFWVG2lMqNpjzWr55/93esGPrqxWL" + 
# "UjT9yCm4KHIKdnERBo1CoyWp37af9vPckWV6qHlT5v0dcuSfWqFEQf9rEHUwnli8DNppjuEUsiJcERSVdgKpFEgyiPNBvhYK0hka" + 
# "w1CSLA43CogKuPuHg1QuyFCJrABjhEWl7KIiooKiiHa2RBd6BJ1JCzJUI0+F2zCiCiCbJNrRGEw4awIyie40xmo6yPXIqvJiRobk" + 
# "mUYzycizFFTNDI2Mwb+Z5jPNl5K9JiunQJZDepORcKcFMukhUeN96ZOnIX3JkMZaXFkB4fRAol1UEOiPHhIJchOiW1QUk+hmYkpO" + 
# "QatPnAcUDsKkoCXAmqGF0SloFJT1coe0OpbENODKaaBzNp09ZppW4dSmsW3a7K51Tw2LFkVVbNjW57bpzNOd3Xc2BpIyN3EHpbdb" + 
# "rjt/dlNtLS5RuyCMdu+AKP3EBWfz/OGIyPJnRanaj/LFprn2z1t2qjrIdP/6udZlq474n4o5ZSUiOthpvPj5RZNZfbumrPg+Vdo6" + 
# "BbP6xVeb4Ls7DOlfIk6ZVFxOiOvKcX0X1Fiujz3SsPJVz4xDh7oiH3C4j9SOUC6deyu299rDvbsHr3VPLRNdfUqbWHy/5nvSS9Td" + 
# "wYEU3dzoLO55wu0frRKmJQYLjbKZjmFOM2ViccYLAw2q9Xsv0Q5hwxQ6Vn1pEXwXkblb8sTRztnTn5UrVF4TQLFCuiP6AwNVTRPp" + 
# "mRfLHWZHLvXdWrzsxh5yOpmDOUW5JiZhdjPksHvGl2oy7UtU40uVE6lM+uyKK6GWJ16EGOefFexJwlEpb0dSghwPf4ypxOe+C6ft" + 
# "u+S5TLlwsVJjnOPa6PIdU1LkKzb2n20WT1am3JeT1/22vFBh2iuHj4O17SELdXxwb7NdEl5e+3Dn25ebs40cZYimm7CvqsoFHAvF" + 
# "tlsIBe/2Xq5bek70INnM6o6j6cy1hTVvG9pHhVd/WY+bQrmeM7O/PaH1TCJ0rCy7/GoiqlDyhNy3lkiFrqiAHwddD1Wvqd5DsPlB" + 
# "FGU1qS+VyVXMhvqV2uvTh/u2vPb98BwNNh2qNAUlTU5BiSNmrKKBBdaXJFskJawxe+ewwOunx3UHUw4k3iHvP01WgQnEsXJYWaOB" + 
# "nHzuzJ3UGTqUOdFE023L5dNeIJtGRQKF4mKxYE+mkyXgugxcx5ExAJBlYIQmVpQsjBcEWx+HE8BgyFNgJBErS5Ym4/FYUITIgnh8" + 
# "SLIocA1kO7hxKtaKbEE2KzItMkk3CmUyoy1mzAhkhBsEIlsx0B8uzAB7b8LWG9t5BoCObDLWGwqF1SFrkUljdTIqXYEvLyowJnqS" + 
# "wF/8ByYFhYKkLxUPspn5efbVdMczR0jCovs3hVRbJF9y2LTOTeBw1tQFamnmpWE++sT0S5LVx+It3W+e/tphfxH/cHlgSBtFbqN9" + 
# "OkPvvhHho3Rq/WjvCilKyMgcbcZVjadoMyUX4tNO1Kebjgu1StYG1y0yPZuJ9mj85v01HHr7I++gQW6xqLvu1KgOxYML936qEHq1" + 
# "IuUa+3jSodpkqtsGw0dGrwnPDrpYh5vHtImkmRN70pRCew9RzcpaTTVjL2cpyl3NcAleNyPwVh6H/qTC6vCKPc3Ky451vJ/BvF29" + 
# "fuRB6h6pnQH5xxxkHiV2OX190uC27wXes3/P5ncWAYsuvCZJ6LZ5J2145rBmaQc5BS9LTsF847vcBI1jj9zpOyW2Nc1e/qGxz+ZX" + 
# "l7v4r3o1A/J0nlfT/MWrwbdeRHemf0T0JLfGc6fGRkbj7tTYFFTH3annX+14OlmP17HGv+wYOHs30EMKquQP3hS1FXhT1CZ0CioZ" + 
# "upnXYWd7JDJl2usR4/VaJs8yN98bVJdO8pg9qHV8s3hyal+JuvGLb0/edEefv5w2zc1rVt7yjCdhq0uLI7rmrdKMLnzWvNt2H3RF" + 
# "q/f5rZ03n9oJPNpv61U9oJAnvcuqrexyNq7oxIGX+vah/oXPKhnGLRqrTqe9jHrYF6ykOUVixZa4Z/PvQO9XF0j23nnKuaWQnrzh" + 
# "47WOB57Dxn6E4HX4jOfoT8+v3ENbCqH3mTs9Tap8+XbG/TXTl/Sxbmzdllt6sgHr4mYQt772uNxVc8qXnqgjbluGZTcuQvfcrPUL" + 
# "v0RNFx3Od6I/zM2qrprtq6ZFut/Q8VTwyKf7uyA6p3Teg65+1YbU6WxiyPPdbaL1pxZdmXbA67jioWnqzqkBg53Rz6Xu02zV9si/" + 
# "/jFF9/s3kk/LofPeXSccfqj2XpA9exbb4eP6dQFDdPYFxnLtyy9Jel2LQlcQWp4MDZaJT09P85IfrWywWVWsaHAvryx9z9l1s/p0" + 
# "pQkHI4kE62rSEV3p7VZ5XrXxZsJL/I6PebPlYEW8J3mzkdiVj22+o2S4csXhKegZd4StZTUneDNf7zcuhgkl/nOy3JJqTvnvUiwx" + 
# "KviDN5Me92aCZDwAIHz+zqEJkqV4Dk2YLDju0Fx4bsyBbEe2LbIpsk63nODGYnimh3gxvhnyrBA2wjEbhG0fmD7iz9ZO8GfR5Eiy" + 
# "07g/Q08QzPzPBEfPCiRrTHCM8hMd4wRJf/CLYB6kH6whHhWf6S26N1lF0/u7i34I83hjgJbaiKcH/VqxY/rqZaG+GXYnKS4hqvMD" + 
# "c75Qtcmi1/yV+wuamhjmbnb1EYyKg3oKhvdvFRKy3dZ/6i7VKZJvSlFa9MPZ43DXqoFPDT4HTdI0Z5rrkuZOe/PSUzNvm6Zr0m4/" + 
# "JZUW65bvaoFxGqMfy4au3Squtw5e/+3aaO3y4uRD5VdOdWI3He9vsOzpfFe6fP7JJfaCOWEWX6dpCillLf98pVBx+ByFtT6ywAq3" + 
# "fsF17pyq9Xk9mQkrTV4tDt23yZlwWqXVhECsH3wxl7Qjs/GS1r5XQzKkH5i1X+feJC7MLltQpZXmItjQ0XlxtYG/9AmCZ6mes9cT" + 
# "m1kJ2e230jLPdjkc5DyueLitXsWb5oZ6JJKENpQs8jGdSqG88ZtzrredbJXb/lbb+G41+tZtT40ou/qm9qClC3pzCE7rblxeu1Xs" + 
# "LC67Ji8f1ee0Zq4X1X+kJPeh30F8z9m3OeKN+zsu6ZX4n3uzKb7M4nAiZUh7g5nqleJaxcSXbZ+J2aG1ylplwfumOglaOXyNnhcx" + 
# "b99Rn2qp0019Lq8SMA+ZEhXLdQtWFdaUuCTOtZpec3Wbeiuly9CK/GxJnNcXfPjlsyWZb31jP569LqBfekleSOMJIazb9dnu53qb" + 
# "PhXYWl7bruqv9HSps8fsxqOG2iOmHyXDhs1rl+9dhwZxQRkcxbH8uGD8QPDwNoq74tMD5++Znzsa+Wtc+G+ddv9dWPifx6NJ/YKo" + 
# "4OD1lwLD+dYfqlVzlsV9zD50bHrqcJbaPXJ62pon924+lJtXkXb1POr20806Ugzs6unJV49IJ1DmXpXkJMuaT/FdKDACBpI4U/N5" + 
# "XYw1RWgH5/DnAXMRz/azomxV7c/ds9UvXxqkvY15S3us8/j81HUFRolVuz3ly086H7aSXGnRoHZy92G7B5YphxX9z8xeuXRF9YW9" + 
# "MneE935ctpVuFvrqwNRl1zXeiry5cEfVzi6y0n1zfYyevWHkxa3V19Aj51OwhHhRNyInT3uV/+CMZ5/RX42XnPnQ4PnyyYig+rGz" + 
# "rUJLXqP2xWRW2S1sf/ew1muJ0OMq+ZErzKSajY4V+M5OrFj7gpq3m4VMFHOnvIiWwWo+2Vr9YIPx5vCDogOhNbkL19pz2uhZmvEN" + 
# "asMzYz8vPCvtmXvHi6OAbn8b35ReTB+esmCHzEqBgKE7YbsP7HLdq2xcrPrWn40LVd7y8a1Wdur9H6vSDuW/E5OdbXpG+mgsK6Hl" + 
# "paPpymz3G9d2rOoWsFAbvW8U0lMY6ZFeFFSUemMsMASCFfGdFBh+e479GRiSjXJsp+ncdGy6UnJNz1z6NbXMRvbvBgYMWYkXGGTI" + 
# "UuOBQQCPg0+6GPI8XoSwJ88hU4pmF1mlW/yVCAHbI98cJwaINRMCRBQ5guw4IUBY/JUA8Ru5/5P44Gta8XV0hLFUtmpIRKW74/su" + 
# "1N3vqLe79dM5I1VD5tz7yXOXHpozV1ifsOfFju9X6XNPPpg3LCftMnIxO5jG1me2HRH8tFIKIxi79iK9t7JzHykTc797+f6ek/dP" + 
# "3+4zaz8X0aJ9/1aQFEeSsfreaE//9Mx+53undu3EC/eOCDfZ5m9bkdxhGpt3Pcl21+HP22wC95Xf9PCYl/Tqo3zwvR2rvu/97mTY" + 
# "16+UrnLvIvGuzQk335PbazfnCuUxtuaiPuTZHZj7VVarfI/pJUblt67aDWKv35gc9smdZiYXiGM9HDE0IIQ93XFS7y5z5pm8/NIf" + 
# "n6fNOCs/Tzt86Ytzq30epT8+EnR/5atUhYwphikfM07t0KxTmyFIR/e5nHfRkyIPJMfje21z9dqIIyLbn61dLbpHRSvMdwNqRG/3" + 
# "zePdjUPPFEoWFMzQEw0+mMPSuviQMlMm6tjBWUoJnKPKiwIF9Lzw4W/WK4z0vQ6KORghaMo+LrH7GCtMflr9/JUNixxtvfq31mdx" + 
# "ZVYVPHqz996+I88dDkpflV3qZrurFA8JXn2h/Eo7xcqy84XjlUF9aKbMTdN1e56XawviWm7VmYrPU1x4JzA/4tJVXXdD9U6Wa2z6" + 
# "nXefV74Nw0+ZnaYxbVfT+oTdtqKPvRPFDzdIW1vMLOjZM32zfLKH/eEElbw9OxOXeB/0oHEXzRH57DRw+/PzSyA+BID4cJ0XH6Sg" + 
# "/bqWkaqPHxwyEdx4NGFBFenXAPFfOr/D8WEmCAiz/iQ+MCZ3K08mIFdEMuKLaTFM4pIoRlhMKJ1B+xf6kMkGPH20/6U+8NaiMXih" + 
# "49/c0NzbkPshcr973DtryXlx0gJWXTuS3UP8K/ZVBp70cxjYl5iTbSpjcHP50RabkhUVdfPdW1TynX44qxtlJV50xcudFev40dMq" + 
# "oWPlJNWtIr2+dX6gssvGF32Pty+LyBiqavwsfmWjtc2JQ10cudcmyn0qlmvk4sTWyzcXpx7J4UjTbXB3NrdtPOBRn/zYzyJgZ+KK" + 
# "jc4fCvaax2abn87+/kiNonZyo61/gRDG++DSMsirQlnx6+tXO5+c+o6XSXJ+WHqIoZ6VkcaqM1mCVh2Y9/7iORPlqBLPFkKw1Y+q" + 
# "7YXLg7qulSbdmu9bYbykvcKq0NtRevh0zl3XnPjmoPkNfbaH1/ncGg7vCRV6mJ+m3TNUdmHdlwuz5UNRq4XNtlbmlgR+HrlyXqim" + 
# "IlarM6O3TOBOc/otV4/r3otr73muaKqrTlaWQh81k12Xu4C8Qpg69+ythTdOfO1Ob1G6MP9+b9FiLf/S5KCyaKsf/RZ7XW5PbTNS" + 
# "TsY8vj1HIYX5qcmjJ8P0qkLv/KpDKZldK5wOf2/s143uXlQnzHi6w19mhYK57zB9KEpvR6T351vWQbY7DgW/jJd+WKp274Zu4wU3" + 
# "6QMve7GaTN22JcqfDKgXF0C0Q3iypmPrYGVdmEY0hLF/ez/5uPXxz80vSzDTLn7Svzt9xtqkmcuadR/snVe6RVrtS3r+2WabUu1R" + 
# "p7CuK6uLVxqPha4t8GFiUuj6bdLyM3Rl+G8u1psVlKzjV1xgeGfz9+noWwsnhy58HVl0PHShyRBi1SqacG1yQjOXF7dA7kKeiRdF" + 
# "7mxPGqLQKNCk+TMmoFFySEyIAUFhYmCxc3Ufv9BB82RNRWSBPKjIMt38P82E7GzBvkHCXMKEMBdJDic7TAhz5v9pHjQmlvn3ohw4" + 
# "5aGTZ+9PZyxSG6WVGVi7bep9XtAyT8Z++4askwavLg4WzHxgkLOqZ3n67uuHCPlK7V3DXfltwlWOzy9x9YcMzcJrZ091PnsWvWFn" + 
# "rur5CvGp85M3qysYF99QX31TueqL08qNIh47KveYGgautL8rwwkSaY2v0o+88kry4e6pGrmbe2l1j7d1mUTHLc46xT4Z1D3Pfq/9" + 
# "Hi/NVcblj8+xTm+hl5yvXbJfaom46nVW/+vPH+RnY/QuWagko+23y2WYdS+210NdEZWr19B61LFQ/IX7zZWJybYx7OpTwv76T7fN" + 
# "0v0uavG4iyGq3VO2WnajJN0nfi918D4mNToW8+mFZ1Z6aNP+9iUXCYevGP2wkXx8MC/28y27Y2np828uqTY9kxm/RRZdzca+zPXr" + 
# "eYxZdEKulrGqSlaS7hHfaGav0RNIquh9bGLSWbJKVWlk/VPmbp8L6GVpxx9VpItKP9eb/2xRBF1NGyO8+xJD+gvd8eXc628iXq04" + 
# "U8nOCD6k65Goo+93QkVfZL+Jw8ctGptAlEkBUWYlPwsxra+sXTvF4mXpqcemN5pZob8GmeSMCe7e091QBkncgbsXXkCLJc6lMWJo" + 
# "8YayyOkOKyAjwkMQ7ejMeENVsjIvABA8QmlET3cHNw83T3cP4gIaMxZEiQn5A9LGYIHw4eY+8bcBelQk0ZbFDI1iAHm/S1zMyIaG" + 
# "Zv9c4vInF2n/Lvpk7Ok45xCyR+Ux55xWcr6HR91aZ1xBy1KCxMMdkvanbSnJsbK7y9qerZ7eJOjuQ7yToznjwGLvsj2RAen2RiJO" + 
# "Uvq0Nm0LlfLdLY63LPbmZVolPJkuU7J+Vu+B9uaHxY2Vwz1JYWj2+Q2tFXp6gthv5xQa1uiFKuQPVCc+rtA53HmtXG2Rdt/2JZk7" + 
# "BN+ko9aoWsVd/JYrhqqIzcmvOHMutvbKY7PQCF2dqCB2X33/oqm3BiL7xZpW7fQtmD/tYxL20A+lBPXe5pITBpy5ukUqc0yWJn5O" + 
# "cF/RR3FgabFkhCNZ99cvvfhD7ItJ7uUnO6Ouilrc0k64X3Zkh01TeAmFo1HJbXagfiBjvwdUaa2o7zlZqb77Y15Xy/WCRfVXrx/b" + 
# "xHwVedO19XEu+YoR+wGUBBImo8Kv8TsHot55+WgUziL3z2muVBTPqZLQd9HbWhM6z37ka4BLy/sfWXv8Py28c2D35Rz5CLaMuvdM" + 
# "v41HhfPOnfLRy4wpc6wvly3Pv9TGciro6+pQvVg3/dIUqHCreFiBaan+ufIpOtjkw1yzGqVCh639W1arjPoksm7UZvZKbSHN1WuZ" + 
# "M2VZwumo0K3nAuo+rVjupKDwXN373Pm+MP2X1GuXrYbDr/scDNx6P+ClVvMMWmn8mi3zz5MFzvRt23nlmHh3RI/kIsGcH88cQ/aJ" + 
# "qd5aE/RxqqQ2kTTjeOdY9JEjw78RTIw+7vGXlpZPm3vbI6m3o6Buz7uTmOAbE6LPby/c/s7vA7+9TnPlBRFnshPZociuyDbdZkIQ" + 
# "YcWAXQZvOcTfj29AsP8mbb/x3YeEkpkTQokuWZusOSEGKE6MAZOk/y7XEb9Is30Tal/9vPhqm9TGZ1WWmpsH1j9qkt/2pmPY7kpJ" + 
# "mvmNxDAIuxR1x3ARZ9f9efO0Ew+kTgnVFwx5fnlZl/9qZ61Fvtcj7EpmVFsP3X53U7nc9QXrW7olRl8hvPmpulZzxSei3N5P3uat" + 
# "okc8a9qKrbVcgwQi5HEvazQPDPdS7I/ezqvZUNA+3TPx3DPTdg3rT4bVy8Js21wcZzxRZyWi068Mhdu8J7pQSvJVu30yjxtF2Ch8" + 
# "W/yIEy10w8bvgl2hvKfX8ihxwz7LxQaXT5XlqDuqBjxY4b7sRHubSLjtseO+BlXdQ0nhmIzQQyLorU3u59G7tDy2H90l4eBRGP0j" + 
# "4OP8C8l7bxlbCCktX/Iy0cys7PTxvReMtroH1JzSfbo7aanJeutLd9U6t+71j4nQSJxyvTtI/fP64QMXhoN6HQu+5c6ZGzr6afCF" + 
# "gP8hTlSb3+sL249q6TbnowqwXtQFcq80+gQuCG3Od+p8/GF4t67OIXoOqda7c+r3lzvOfgg7naxO3Xbz/ZN5bT80B4xyTzxqO79o" + 
# "cbvN2wi919fOCkm8efK4pGhg+opIjk7Vgrw62gO2gYdrcJTFm+c+yymjQ2cet5lbuI0kpY/u9E9QnzFbCJMngWv5qr2Ode7wKhGB" + 
# "rCsLTzTKxm6zlptGli7ddsmG2H271ImZJozrnbXZ+HUHVMjRFWrXedrzbqentQ2IQlfJKTj9sVynii21aH7+sb7gepWOqmB5xkSb" + 
# "EflHfiT5k0spJNsxNCSb/vzN2RSujgWV5MNjGQ5ORtycTDQ1m0U0NJ1FNDOchcRCEf6P81bgoCeDtvU0VEF+qsNKyMi6Muir4d+3" + 
# "FzJC/CPpCch+mjAMQMsfhqCoBBxM3aPAZiMu9g+nxYwPUFSC/38Pia4eS4guHvZjLZg/tPzbMFVJWGUt+Klc52bCqRG2rMyKw1fb" + 
# "Gh1veD86W3J8pRfhQVlr5XO5LsmC9ULxJRmpU+coF59M3qnoUv1uqi1l7y2vvDO7ngqvUEgg+e9TVRVubzeYPsCk53Xvv7O00+4m" + 
# "odyJYiXlv907bI5l4oHuo1ctt8fpfl/XkeB4dx9+j3oLtnxqZ84Np27Fy/k6fWVPCIcdXixg0fLePRuUipN4Vt7UXWIwe3Sv6nOn" + 
# "1jSl4dNJzue91La+K8Ie71gxS83L0/AzlrE3IabvdBUhdnhYYrC7IC2uQeF54kVHMyXMtVhbYv/VJLPo6XKm4lLXV3gfWFMypXaK" + 
# "m4HH3ezCunOF9sn7Q6OGPGwrmtTlAuO6X7y39XHoD8jVeLSkOUcscsrOQymQZl6O1ePAXvmjDkNivhl2Z1weHuXsFBSKoTh90kj5" + 
# "0oSeY/GpNqF3//XXmQE7q+pvGhr1bnF58zK9qLr0QNNnqvQ7whB7zdP0gqLs76MPncmpWXve9Qv+GDV7L6MwM3b25wX4zKzTLYXL" + 
# "X8g3DBWGLO4dXKPPerHV7NKW0h+3446bXjc+c7rcx9NRuV99V5rMWU9lt7kSp88M7qG4a6p1dt4jT6cq67XM/eEdpdKqvjRoc1uU" + 
# "x3tZne+JF5w6Yh3WvGmbMc/nrZ7ubQdqlcUCsL+7nRN1RtMurL37vkX5gpigmtIp+UtqSjVBcqUzxsNUNQhTpyeFqd9e4P0MUzSr" + 
# "kcqdG3zspesKp15NDX5D/eYpMzlMCST9kiT99mbPmRej5pApkzMkPOqvZkj/3EWgna2D11iG9E9eBP6U+xdTJPhqRkUKq0FWS54a" + 
# "TWPSGAaRtBh6ICUG3t00M39WEB2Jogb+rF+cIpJOWXDO7fl0accui5auKGPBFMN7uFe0CgkDR0nr2kdikY0qWfNw+3b0PhoV9Vxz" + 
# "54fVo12ZZPfMlJUvaAk5G7SkcsLbpT1VZhgWB0VnVh6RPM5CGYcoDXndLlOdO2dHh9m0rQtdPx8Un86ivHjw9b5UVOcWl0tCP4Q3" + 
# "fzil4kjyfiBP6Oz7lnwjE0OKOa5B0nmd4xI3cFA9eJYq12t1fCnhTdq0pCmzo+cuep/TakmMVMiStP1gd+AIeaP5I0pIXS6qCOtj" + 
# "JU/YbXFro8pJC2s3Vw0xVnN7wHOrV8Lfslnej4xSRjXl/O5UHRnB7shlVYse+PFw69oOr5WWbuefhJxRSyBTdibVDyfst6gJMyVc" + 
# "U8q5Vi1QJR1Wtktnv+ZctNuHkKxajuvJxEPrZ5ktuxdaYehhZXPGTfFGl8XBrK8rXsaueVVkfpAllUPY9WzTfa3Ob/hH7a2qrQlp" + 
# "pZl5TGzXxT0v0ufHNbiRYlVb5zZ5fXFzuMa99X03+mt+P0bE/9vdREnptFfiKP3dPmmGKXgTEMzIaBQK5Nb/rTD1uwj586+/iuLI" + 
# "ChP+SkzUEJwCi9BJUDH8Z2KK4zYjhDEUnfjnZSA9+1kTMRQnT2wlAOsdZ8QaAi+g30T4KGlWLLwbu1g10dLy9BPmVbVf4g02BQ0Z" + 
# "C0Aq3rXlpCrdri3cFFX8jOkyKgNbtypZDl+5XaJcu8BbFJM+FeVh3ixqVv+hXb21Sf164DTC6KtDT+dkVy4PW1pYtCUy50DN0Zlf" + 
# "A7b1b45cUuzKUS7YHnfgyv5Cu7dK1cJPjfUzKj/v3B/2PSxdNzvvtJyUvGv7GZdrgxkH6hpP2Da4Dx4/+MVJ7VjN7LLQbzY7/XwM" + 
# "N4+6tCk/XpVmd7ExgS1as9fyjZHBvnsriFPyX99WrfGbW+PR2BvwNtx+qLg7vxStG+Fz95v+Ek9q3B5/t+cfJN7uPags8jSnyroh" + 
# "OfZ9ifPV79/O9X/1pgiupYgVLtspM7+wtdEsq+ahqvQ3aOUToRbp2GWDV2K01zs+MNzDTJ9VvabW4ZG7OfrbpZ2j3Q+GSCSxCzpZ" + 
# "Ht+X77V9jr54ebFKaHR+xqifzYPKMNTt+ld59hEnnOalxs3qzVjiO6S4elYHqSjaZrT5ltRx085FDBlUUv9Q/rLQvExtiU5K4/3D" + 
# "oiX1L42m3ri21v9L+e7amWazriVtOEysj107T+S6ZE91uePWQw27t8nXzOhU6tqcWYuandVxPCu++MjBizPmT6+5lbGg3V7qo3CC" + 
# "gWK47fGtVwXun9rmkXvV1QAfuKa8VM4nPBBj/DxR2MveJPhOSVlgivZ97UULbp98fTBiXR03o9EKdeopzpFj6Z/JGLZ4/f1FaYxP" + 
# "8JKaL8UpGA1yCmbqT+vBG6ZgJAFKFN4jK/9L19Z/cl/ul05F0TBYNBrskniwSybsBZGff4+JAlthvAVnKIGcCY3Is+BDoKHxUrLN" + 
# "xK1ghCVnCVzNFry98VGX/ztbxRaPhShHa9H728qrS6/GnQ6JOho/fCkpCFW5xnxKg0bgXUVR099sE3zxHL15B/1IazLaLXuI7xIj" + 
# "H1R1fTtwZqS+MKjINO6zjjNG0IG1uW6217odu5y2lb/OdXjTelNm7xLBCye8t1h5GMz2Ec8zO9tDO5FcDKWxplqtWfB47cp7M+w2" + 
# "B6o+Eqo9dvN0+YLM9RV9j7eViBjOzkNt+uY5IBCstJijer6+Oev+orJtL0KeTk1tZL/eHzDtq1xYXqqOR9yjugaVB/VG8UcZK/L3" + 
# "U1eHOY1MqQ/2aXnmtMJ5/5KS7bXiI06+2/YPM2wyPAffuSw5PkvWWN3N0t7L8uvCGc9aScUrNWQftaMvDG743vtl1gvjL3Zyndqt" + 
# "fjmo559j1pc2FWzWzUhNetl/CNNbpt/cLEouqzm/MNm/UHjwPe2euol4Zr3i4oBH+5zir2vFEjuKT8bVi7P65r676zFMI33Jv/l4" + 
# "dK0Hk7CoqkW6T2CgaF74lCN7bmo8+q5esOF56+b1Qzc63+3j5giK52Tq5j/U2xfC3HGBdEFIMczCsu2e0utj9xLXoSIc21XW5Ztt" + 
# "WLYy+Lh9eY+kbVAwTrfgdHmH0MmEjB1fOuIaH35c0ylmrHr7bofto5inXyQPLL0sYXP53nvM2/SNxdbYBdXydmttdIp3THt7obz9" + 
# "0Mqyw1dQjlcSXTq2HtslvnZLZOTG4yKVZ2Q3zrb8uKvd9v5CndSBLdz53BMtV5675aw9gT0keC8k41mF6pabgxf4fx/8vwA=")
# 
# $FileEXE=("7bwHVFPLFjB8EhIINfQiLTQFBTwUkSpBWkBQpIkVEQJEIcGQACJKExQjVlDsiAW7WAEriAoqKFhRUcFGEAtYACvfzDlByvXed9/9" + 
# "3lv/Wv/3ZnnOntmzZ8+emV1m5gR9p61GxBAEIYGntxdByhA80ZG/kQgIIqd7Wg45IVmnV0bwqdMLjGbF0+K4nChuWCwtPIzN5vBo" + 
# "c5g0Lp9NY7FpbpMCaLGcCKa5rKyUoYjFezVN8wMJ/EV9T5Hcq0XFAN7q5qXsA7D5e4IIzk8pwmBcylkM8lIOYm14i94BaPojJWU/" + 
# "BpcvwmEiVvZnhUdDvn82BD93BInIFkc65W1YfbgORB+RJspZIsqgIBJUSwO85PGpISCiPBFBxEVt+iCyGp/MxvkImNfZ6X2N+sAf" + 
# "y4OyyFlHBGmCmTgEKYELMxuwA/0gAE8zBTANQQIBqLcGMv3F0qy26hNUlFAEUSf+Ob05j5nEAzBUUSSQMj6OgYkGpDHnRoTxwsD4" + 
# "VHGeiLroGZDo4J85TobUQxn8EGyuMPrBdBXmcTghNsbZoj4tf8OPG88NR0RzEieis/kdHTOGE47PEZwrrF/7P9CN//OZ+H8r0QMY" + 
# "mW9oDMEDhuAiI1f2pD6CUKdUMHKkGbkBFEYug0JVIPaqrKchCENQxci8RJteVcvIXEBBGLnkDkDMoLq7UKpqaxk5MwwpUzBeuWQO" + 
# "rBB8YeQQBA8ZmZWUXhV3wKCrisCTPQ11hSG4KZQWh3CGIcoQVEO+oYBvLnkMbJlDgI0YvUZU0Kq2FuK3Qny1C2YpjBwXIBnZW0Qq" + 
# "qKyCNJlvGIxcH0Oa8EZvby8jV6VqFKjGEATQqnbIOOv0fjvOw7qwEfm9HmQt1j/i2qHtc3/fno23X/rH9qC1MWj3FtT0qlB1sXHR" + 
# "A4KnuARDyS9AK/ERfBB0OtxcbC64jwnuJVC+J9xLhNNUI6QjouEsbxSiALfkEV+/t9rhZ8othkD2vg6CCBOwia0BQ28kwE5OA2S5" + 
# "HRlmPXVE/fWNIVeWhwkiDtc1c6E6NYHMEEi3A4mv+whc5X0cKngkq0ftmr5ZFXzScUK7IuA6HmuRB1hlVVDzqpYPGBtYe3VGTqCh" + 
# "PCPHx5AiGhRY2C9Wj0BVCOhOFmu8QReOsoMhUPMJH0/yEvBsjRlZXYulGA4di8mMUR3tRKsuhmj0QiKw9NVpKYbGCF/qDLT2tt3Y" + 
# "CNUYoK3Ax1Y9vaUCDDTzC52HcQEDk2CEM0jLA+1CGAIfO0avSqo2qO/p5Xkwem+0P8KaepN8BVfAaFIwjcaoXACVl8MVPg1yMfwj" + 
# "FzucC18TkwIbEE7DqHazM4Ya2S4HO6hgCFIM/QQD6sVuultVCG73qsgBFqt7VXQBWFLBlwGMDWm9KgjEMgSBhkB0ItZA4KPAYGRd" + 
# "5UkwBIReP/nV0DYAw9lgqlGXWaGzqn6tIdD7B8ek8F6u96rsBrFgeT1Yvl6VZC04MpBZoDXAaPvaTVaH65/5lZowBjLpvchI/wr9" + 
# "PVeHIWD0MEZVMjKFFEZmj26iOCPz4oh2qXKgQUidCdTBEKiL1a64EVa7qlMBvCKGDLCRINHa06BtCB5QFQh9RguUG2SxQMEQXOtV" + 
# "WQHGzjjXi6dUBlAKh8vUpZWwOrOHmmjoIwDG5SrvJbjX1xM2JjIY0xWSDtKWg1HWUEGzBC1G2Qjcm6VBMflAKxhAccfkMsh1JuWq" + 
# "WFshw6GSQR3fxsj1JYAZ5pOsettHMtK/YGPXYOS6jAAECd7t5xm5SSMYma3NjBzPnnaK0BgyE/T4AKXJcYDS5MTLA/fFyJmn3quS" + 
# "qAmlGds3y3CFZk6vEsp/7+2tFc79Bt79NteroqeJrb4UsLReFZImtvZKf7ryokmFtoWbFe5cgUOFjlUBtPMJpwMb8pEf0I4CWIr9" + 
# "Uoplw2CHPLQPJ/DR8IO02gyH6zwgfsgwOLZ+elhuJ5YQlnlSRIpnK/LMIv8lUPgLcY1/6diDdipYLOFmKegqeEowny+FrQmvFR8X" + 
# "I/NbL09ceBsoVK3Q5SuYqLZW4kAflUvWxLT3AfDwXRcJPCksbgjvQd/+y6vitOXQdwrpoANhMdBVoABzYX4VzDcKV4I8RpGjLiSJ" + 
# "YfMRLyyFsSdX9g0Awu3AqIWReEMJTGK+P1YW7iZj8ssAyvGw/FwSvGbD3HT4Msfb6MHOPMgYZ7LwOqRRhtUCrDVfHJe1XAIKySHj" + 
# "8QzMpXAUyFtVYPOGlUtho4ckyBMi225K4rQwrjJyeIbycP1RfLC9BNgddYkNgHTLLvoyHvCXh0FheaNAdq4ddIoE6hIDgACa7l1N" + 
# "DrDD9upgzCorhmFDjwVAiEpiA5Qq64Xe9QFOMAEnsIYEkoCgmqxih++i2in0UwSsr+XXhU1EOMckuEaNjExbhKcDTc+ciM2DInB7" + 
# "Lrl+RKurQL16VSrA3lk4bwCtMqQl4rRA1aSF9yiAIp+CmZqwFIPqwn0U6DaAHt4WUIT1Pb29YDmdSFijIPqSLj5ZuA5QWN06ShBy" + 
# "AS9BVbsGoNDEKRxA5KAhgIZPgVVQmekMAc+QAV1pqGg9nsIQg2fvgCzQUwNAvRpAPQixddkAnR5cEO5PaM9AM8s1/rAXWa/xl3uR" + 
# "KP2+vQgfdFbb1ivRrwfOEtgi6DEZApIRivkqBqWdzHCo4SlbVXQwqEdlC8ciCP+dJa4sJYT2blFbsLgSV8g5oJYgnAHV+AI2pXyS" + 
# "ZUW7svAYXpC0uiosBtn21yUEjEGfjaU5+YGWiOABPwqoS+Jc4UlxTBLjrEd8Q6AB9mOhpmPS8eWhDcDyBFxac9CDVSSVQ36sjrnh" + 
# "3o/UVLLkWDgJZEUAYFERL2oCcIX8EmzVCZgA0BhgSBHOwQweSKLuI6gs852GIJF25NiXvb38JEa4bOFLbOZmQiB2Ld0OntP4oWXS" + 
# "REjmos4P9Bl1kVo6WRkEKXWGWAO11EWckSuT5pMrc42Ro2zo5dDAUxd4y/g4VHKlBOMpYpVgT8MFge2icftTq1uMrFv4LGUmGyKL" + 
# "YE4KzKs4gERsmtVFvmz5A+F2aKe3wJilwZZLgrFURdEGQQbG1DQnCXgOWf6AR1pyiy8jtId2eF1oBUDfgPv9WqbTszFgJwQcG19C" + 
# "KAUmHLrK22B2awFa+FHUF4PqdhvuM/tiANSTM1CVuhs1K7obe2vwhcT2XUEMwRt8t0WOA2dCxhnLoqdmG+Hm16GKnwjCnTyj2h3T" + 
# "VbD/UIbq5Q7iiXtHr4oGKIEoawHzKng+11cdL8vCsrs6QHQwKptpDCuQt3LvYFhVMsrxmA04GYCCVX9vQOpKsOCvrfCNvR+jux6u" + 
# "vzU2XejMqlqriqraMuiHwJjK4CkMji1XVhIMHWz2k5WgPpQQqmovggwwKgLAV/2CcA5a4RxkUgyFr/AMEZ8Hqwo7si3olZpXAek7" + 
# "rfF2LRAKrtaZwPlvS+2F5ovNpdXVXhVHJTwg2ZfjmkfhoyCwOaY7EjBNMziNa1ogQZ2vlnmWsARILZcgC3I9cCqp+X2aYiwaA4KN" + 
# "4bAiptP9ZyGBBgjX6Q7h8bHNfC2w0SbxVQUBtNyM5q8xrzJ7iAkqYPdF3wjORdhRCIsHIN4KA8Wg7YCtWihFOBHPC5+JDeGdqz0F" + 
# "xshcJz8AwBYdRHIwIPFeFT+4zJlVFIbDU24bfsbC2A5qOwpvazikrfJftAV6EwM3+iACQC7yVhVWV6lF6Z1sHjMm/QOLzfSSbhAI" + 
# "sRVO/+jJZPOlb+cyeqlFgi/8WUYdzr1URjW5wALBzuUgm28Br5x6e50qxAkIz9hptjgR4ek5xUEwjFzy5XtvZg8t0ZABYh4BD1/U" + 
# "nZXxym4C8jdLBHHJrCG45ZA7QLZdAuBaQcbd6qq74EHmD4mU8VZXXXJdJEDfH9wEt6mnn0vGS4MWRNDivCXczhNSZMug489lfKUW" + 
# "uQmulcF7HgdhChUOyU3wqF3cXdDgIugEZvUFhVPS/LOafBvF42g1uQ7FYyJQ8IcgSz3dqhyvC4jeV5MP91ddQCHtDhS/HgJEmtTM" + 
# "sYAB6INQz6h8RmNI18NzEw1UaVEzEWyv6WZIMxR3FKdmdULvTI4CrY81Z9ZQqsmBKILd1eWQ/UHOpesijTcns4ZWTXYARTJWYQdy" + 
# "5YAKHAXILiDvZtAApPoBZLGCJYcG/lisB/2L9hf5RoBIC6AzZQngTQeEj6rJ70fj0oIm8L6mHezwyN2jofSv1OJlGNTTHUADyC8B" + 
# "xoV6ukUpfmI/P1eGQKUWVoB4WymUdxFcz2wWT2/pRUgIQ9YETF2OrDtYc+gXDMC4VQoBbdoXQoI0I/PZBVBeLWKqEq+CMQWdNSvF" + 
# "SwIwhgeqJKA6GgMbEcTAWwMetjuVD8Xt/9JozCqreo1GAmfXa9REhe932LsDe3/A3p+wdxf2Vscoh2HvE9h7G/ZGsTcXey/B3hOx" + 
# "tzH2xvmbYm9z7L0Xe1tib2vsPQt722Jve+xdi/W4DXunYZj9WN4Ny3tgbwb29pbHNgeDUmQkVXcJdsLpbR5aN6TeyF8eGvZyGtzT" + 
# "Lf4I/CQ8mAfh3ug1QxDk17eHF7vmUkI4jV38qsTKwf1O3+UvFt+Aw2YIlsMdSVsvYEPvZ9HAEEgKJIXVYEO0WkQJamENwepqui3Q" + 
# "xApqXqWgEuD//kXU/9L/J4noisM3ohvRWyJ4VgT3iOAKEVwsgjTXwXxMXXDIE8EyEXxNx6GfqN1hUZktgqgIyongG2ccfhe1L3Ee" + 
# "3E+IqF+uCKaIYJ4IbhPBEhGsEcEnIvhpiNzjh5QL3EV4NxxOFMEy98F0GUPKyW6Dy29E5R4RFBfRy4ngNRHeUFS2FMGVIry3qBwo" + 
# "gntF+LkiSBfhQ0TlClG5SQR7RFDcY7Bcqn38hshvO0T+PC3880EfLNHDYf0Q2Jfu0QaXl6gNLvels6o4nvcn9f8yjcHbrRbxSRKV" + 
# "ge/EoLUI1tv8Hj8nLIIWFhPDCQ/jsThsBOn4k/Z9qXdICmLPY3MS2TRmUjgzDmeBJYwvlxu2gMZmJtJimOwoXjTEx/O4LHYUjcfh" + 
# "0GI47CjEjM0J8oL9MYEQtABmOJ/rbjugv382Kf860f1+z1rdEscbW/5J1/8lef4sfbL5vRw0kXyoCNqKIF0EGQPk7/uWJwueerAV" + 
# "o4MjKF339/0N7Et9MpgHcNhAxvy5fFifA+r9htBCHn0JPybh31KNh9AN7LfCD0EKx2C6/Jf9lg2orxlCC3n8rt/Cv+hXCNqo22A2" + 
# "8KcJ7jfRAd/Z/EA+yeaP/Q/k2feZcaAc6kO+1RX49csySN4hdH0J8iwbUPdnMgwcH+wD8qsfwhNeJYqliaXJjMU/76Jj8U+eORoI" + 
# "sh08ozXBAQboy2rwfADPeBqCbADPMz0EI6wHzz2Qh3fQnq6BPhBXqCD6hmoYi7mEQj3882QfzhBFf7XBcUm/vsmas+A3UENsNMAe" + 
# "EegPzFE0PDIKzDcoU2DZ1T/QMMQVi4ohQ3AQOXswbhqkix6E88Laxg3BQWTSEBwMiWmDcRi/ZYNwfhi/1YNxGF3BIFwgRldoic+x" + 
# "CIfRlQCcHxy/6JsytLtPhL6yIRfSAH+A+CC/cAmcGF5sBILbdP2vtobJyckRc6Lg8tiL+ubywg3x4SHqg3DTsL5pA3GBOJ3xIBxO" + 
# "hwJcIZQpCZex3gHEdqSvDBcR/2Zfg/xaR+zr9RIn/BO6CGeFzYvToPW2xuYA7G+MJX7hcE0FelsA24qmBepxWl8ZTAvmp/rL8bAJ" + 
# "fTL+0wPzOfFYue93A33f1+E389nY2OK54YaoBUYCcH5iv3BDvrr/PhHA6VzckogSpEiIlLU4ImUpHkcgERBSBqiDEOzzCFJkRCpD" + 
# "vJkUJzabCHRcQ00cUbOWQdT8lZoV4uRn1wNbSgHzapsDXhvAsxdOvNRsFTAM1HZiE6gmEomk7QBLVEiDVqdHktqPLCHdIfogsyiA" + 
# "PxH260eQFkekLSWayXGk2WJ+RFRDJBvk3wQaR78Er3bIRQ7jGQ3mQ4FKQqjWEgjVUjoO0pHAehrLgpcyeIgyxqpgWkghyAzobzRE" + 
# "44F0pqB6tgWksUEkqeIINUIS8KEgVH/puGc03D9dVUOQG8C5mOjjkAh8ibJGf1k0d36SkC/AwXbQXy0dBuQCPsdTH4cEIgEhQv8o" + 
# "S0JkraUQWX8wVmUKohwhgSgHiiPK1mREWVE+DluPvnUZsEYrRD8o6XD44/pBOf2AviY5DsZDP2/s+Pu6viQUxZg+f419kpEfTAOL" + 
# "Bb+hM1b4I7+K39Ah8n+k6xsPZYhczU79+TiwTgwUt7G+ZA0dGcSN68cpwn0uvIQYgBsOcCWArnDAWUMR7JspwCL2DqCzBjh50LZj" + 
# "AC4Q4EIArnkALgHgGAC3bAC/9QDXAXD1A+hOAZytxR/HC9P/zmWDy/87l+HpBNE5nMPn0eN5EXS6VbCz4ZyweFZ4KAecM5hhsXS3" + 
# "IGfD8OgwbiiPG8bixdPdcEK6BR2smw7Zmc8OD+NHRfNCf51fcIKpLqETQ6YhK4nOoSH44SWUyeVyuH21IX7u493oICK6AYpJ8ZFJ" + 
# "9L/bM/ae7O7iEgL4XyY5xzN58bwwHvMXAxYn/m80ZoROBN1bk50TWRFM9r/TeLyLGyb5E9B3HJ8X/qstLvgcfuS/7p6BcWjBObD/" + 
# "CYdQbziDod6QTxjJGbD592fQxd0l2MKSjskSLeYcGcOPj/7HXMBqiBOcnW3+UXvUgu5n05cTAfo0KNdlMecoDieCDhYmFDBm9q8C" + 
# "pmCIb0Cwq5+FNWoeERODIFkE9yQWz4/LCWeCbUsaaTKfyV3gx+RGcrixYexwpiuHz+YxuYgL0ZPJc+VzuUx2H7VXBOI+ABsYDaSP" + 
# "AEhEQwxgAxbE85ixgaxYpku8ByuGCXPIRjEvNovHCothJTMDfFjxPAZogpSSA5i8IHZ0GDsihhnh3mcXoBXseRfsw5cTwY9hMjCK" + 
# "KQgywd1/oruPlSU+BgQJDXVNSvLghsWKSLhgZ6cPsGDo/XYWGsEEM8xZgDgisczY8LgFYFfzB5pwDsQ7YBSxIL4biCiAJLEsNrAa" + 
# "sD8FvYXGxzHDWZFg1XCpuTD+QyHALHAS3fuvJjQBdTg+Qf29IFq/w4K+2dhvQINd/YMmBnr5uoNVCrXAxzgQh2ME8GYDeAq4Yw4N" + 
# "D4uJYTMToxENJBa7XIFnudB4ZnRoJDaLoBcmMh5ieKFhcXGhvAVxTEQSjo3J48eDsYXxooG7gTsAKEYkK4rPZYayw4AHSgwN40Yl" + 
# "IIgVEsr6tXh9VUx2AovLYceCgcAdcWgU4C+i+h2JDc4DTiYytj8fykSCECbQQ2y+sUwgLmsk/LUy/KlpaGhcaCiUJBx+aPlVAnKp" + 
# "Aonxtiogh7d2QkK5zCigX2DkPEwvQ+GFUwychlCwiIAGm7I5YeHz8PnDxoyTYpRMyBdKAGY1FBOCgPcazonFZVJHIrlMAK0HzQuH" + 
# "jTHnhc0BLICm9cshqokEAQDTAR3QK5cnkgaJQvo1LCyOZRYbb5bIYpsBCjP8AsssxsLMwky09kMooplhcX9VzwU2DMxvIMkQCrj+" + 
# "f8UBmACL8xft8TkbxOF/6e8luPeGZwf44Pc2lL4qYl993/78d6nv1wb/NNXNpN2KvNPPv+8cUzbkPtLc2SV4DjAkzL3gQeVP6Ybs" + 
# "bf6aH7yzxcwM3/b0NfkdPXRbwNoiOSKe/79I4GxlJY/fc8DvjwLw2IJ8jTx+tnOzx6GRAk4Dz3FMUT4awGTw+IB8CoCvwRMI8m8A" + 
# "dFHEadwAPKKEIBEgXwKgUAnHQ+iljOd9AAwFh/+zIA8vAbaBpxbeuwBoBA7kHbBfAH3Ao+WAw2WqeNvVAJ4R5c8CyFXD8zw17BsE" + 
# "JhuEW0X5QjX8bzmsHXBoroHjAwHkaeDjTQHwpAhfBuAHUf4TgKnDcP5pAKqDszrPAYeOmjgeQqYoHw1gkSi/C8AzmjifswDO00KQ" + 
# "LaDtXgCrtHB8B4DjtUXyAHhEG1+LEgDfiPIQGuvgeQiraICHA/Z9BjkGngoH7NsMdtdY44DfWWrrg3ODPX4PAe8YYhxwGAqevN/c" + 
# "Efwv/b+aCNj1izp+3TgIj317+Q1eEv6sE+m/Sxya/MTgNWcwEoCEgrc74g9yXsgkZCIoe4G3B8jDdI70/ifkR/wVAfBopCYqkZA/" + 
# "fooqIUJcAMJDuAgLYYNdjAeAMQgTcGYjkQgH0KzAaFCwT0IROwzOwf4MaTyiAPCugCYWiUPCAP0CIE0YKDEx3gEAhiN8wNkdsUVo" + 
# "iB/YE04F0AdAN8Qco0lGTACPvj7dwBMP2kBZ4oBMLMCb/VteLqA+DrRhAWzYL0oaJg0bGw0H1NLAvILdGMjxkGisNhrjMw/jiYI4" + 
# "3d93MHi4oPf+Pi2AjJbgQbEHAZRKgN4L4w9p2Rjn/hEPlnFgz4P7jUOGAz4+ABOFUUCZ48DcwVFHAUre35g7OAMx2Aj7W8VjJTiD" + 
# "ULoE8I7AZnkiJvckESVLJHffuNn/tvz4PPhhcxwB6MMBzZ+v+5/zscbmfzCfoaswdA3cMB0OBhy5v9FU+C0KankgqIX6GA/qwwbp" + 
# "kSSpZMhf5P0HEorLpV5EKzIuQotsixhFIUVxRUlFJUVlRRVFNUX1RY1FzUXCImQnZaf8TuFOZBdl1+pde3eV7CrbVbGrZheCfa/A" + 
# "7n0LKwqFheo7/uMy/i/91xL2N6VEIoJmmMqKS47MZmR3yxIkiIUZo36iGaO+EgkEC2lUUpw8Sk6MOIyMoD7iUqPECSRCxlgigVQ4" + 
# "DnVE1QZgqKikGAEpJBUR0xBUb0A7knJktr9CwjqpsVkx62LKDa6TK6dd3V2YYTQbzSBz0AzSlEIxIoFIlGd8X3didlBerk3x1eU5" + 
# "9/JU0X6pCDKg/4WYOGJBJHEloud4C01UAxYoMoqe4PAMDrE03zB2eDQTnnkt5FE5WCkhIxEQFhPJ4UZYDEPVIUZKRsGVA87RHJqr" + 
# "C82HFcviMSMs9FBdWCcmo+7i4kJzZXJ58IYF8KQFMLkJrHBmPKqjJmtpgY6xHINiaRoo2lpYWoF/Y+zG2E1DgwcLp46qYr0pUQOY" + 
# "4NQdxfnVlxk6CutLybCvxo8/J4YVTnMFh3taACuKDX804s/h8Gj+1jZoBlF/4DwQyIhYBpEK1owoRcwgEpDc1jxFfZIhz7xX1YC4" + 
# "dvmpwzZZBz3vGKwZNa5p0TOLwsmcg0vWPPdffvLZ+if1S8MNc5b3vldc57DozKnl586RU0dsnse8vVuGdfSsl92mzlj2/heFmSMe" + 
# "bpId5dc2YfrxsgibXYu9nfbNPxB2PP64o7TM+0dWU16etx77fIPmzB+6ik4ZYgmvvjlH3sqzYH2NPW59sDI5qWmt34eI6v1mpANV" + 
# "c183jy4ubmLfF/Y+1DtAv1D+TnbblQfbNr6/8kR3n0zC8RG0HfdO/0hrJdx6355hkh+X23tG5ebPBqpNkfkky9U8j3meY5QSyVaT" + 
# "ws3LzFouMItJ89Qb53+tpXyIzdkof/TQo3GmL/arl1yRIPCjnsS2hYfr2KSycs7vdx/Hnha6asf061vRbFQodpx+RZZqWxe1N2DZ" + 
# "1zKU+ZVT3ap9NJPHGnfwUrTD0VdRVptOUZrTyAz6u66MCI+9n+NLxPM/xDC3XwiarrVlyrDqJI+UuP15mhlqB5e2nboql65Fv6eq" + 
# "ZvJ9xhb1Ua/dP78/dzdqkvEs8rvVPsmtVz7Vf/9aN87SQ4lms5z0unS/hMcW2XX2kpEbQ2aY7CyX2YPaOtZ72IxJ2XL6XdXdL1IJ" + 
# "XxeTNenX1o5pu5vccDIVObxv9f7LqYQt8kdVv9ey1Zs4c37u8SsuW1i2VcX5J02GX6M/TSlfYzXSNuzuxezO5yvfhH56SQRGR9iZ" + 
# "QVBEMwhymBprG5CA9qUpFypIGYxb3ynx5tkRk/cZu1Pr0V0nUG1IIEdSJSlbtq/d1DtmPWO0MX18HM1mzQy1rFeY0WhTCYReEgnY" + 
# "ZDZKhWUlWCajYgCgShBhRJJBpcQpwPTJZAkxMVQTImkkZVQRFRcngSyCUsTFo9JlgGtAXWGlLskRtUdtC20KrbMto3m8OPvRo8O5" + 
# "MebhmCmGh8HMaGB7A0yvz/LMAR1q3dcbgUAyRoejhn1llJCtLuLHCY+PG8RwiP8QyyAQEMULO94LeJsK3MpYHicPGErJ7FoeVWaf" + 
# "fsF9+SJ/ib25uhP1sux2zptlRsu+IF92eIFDQN2Jb41u58UfzAiPukNXXeqWzR15z1Lls2LmxS8tMxXoUV3jR3AvGzwj2g7zoT17" + 
# "ROiu85g0vCglsmKyzakcYmD195BvMci7nwV7zPN3yASY6HIaNfZM2tZ9UPL1zIwrgiNpxefSGf5LLB5avlF5scfHKcYu/o50lh2t" + 
# "OWtYdEsxw3Zfg41RYmWuhurlZT6Ri0aH3ygQsp4edNw7c+tVremHGz+O5t0sW9x1P3Orwvo5mw67Kz1MbfL89rTKf/sr8aC2rSs+" + 
# "2M+ZfPaNIdXkTkjakhfuC6c1ohniymiG2HeRy002OPwwgLWeuqZm3IxP1c+dh7rcKX/Xq5mjprhXMxri1eDtOy2AFxYbN8it4e7U" + 
# "ytLylzu1sgHFX+406O92bIqOxDs2+MuOgbP3Bz1kEIr+4E0Jq4A3JSwnZhDSkbqCRleXA+yMUW+6rBYPt36Rs+L2e33FtMBx74cf" + 
# "WSGXnvm8SN/q1fenb5/EnanMGuUfPLZgxrKn8xJ27ohtmjDfKG7Li6sbXbYjl4a3vLyxvu6Zq8TDXS7BZe3qBYobHO/sq1xNLjy6" + 
# "u9XMLTpsy4sSrlWtwfwTWa2cB88jhxlpUmeuTHrhW498TNgs31L/THhDPTt9yecrjfeDOq1mq0QuEl/2ktj98tJtooMkcbud57O0" + 
# "ktZ3o+8tNJ36nH991Zr8nceqSD7+5kmLzx1RvWxH/9rMOeC/slN56WRic9252TEXGNkynZs8WQ/yc8tKx4XqDTe8V9X4jHKg+94G" + 
# "hCXcOeF+U5tOVaapgBb1cuMdmYvHJ18atTv4iEbxKH2vzDnvH8W9VLjHdNHbqvbmp6bJj++Gs2qLz4Q0HXX/qdNyVvnUKVLjLL9v" + 
# "E7ky485yZ4yobDUc2TQ5eqZK7dOO9/vkTLOzgtW+lFQ5z9+hYX67YF/21lOLxj43UVTZw6apOJUZHjBRXOdYEHxuga3U1NlH+rzZ" + 
# "DLAiIYO8WVfi3MfOPwhKvao7YjKIo+ulnJSNBniz0JC3PhbJRWHjc/3TTh8P26BRZLn5D95M8Zc3o6DiAIDw+TuHRkEVcIcmhVJ+" + 
# "OTQf3I25o66oS6FzoVO2wwA3Fo+rHubFRGqIayFUwj4dhLoPVB/zZykD/FkcykY9f/kz4gDGvH+PcdzYcNRggGNUG+gYB3D6g18E" + 
# "86B4fyHtkNyYEJlt6dpGIT98zKJ4R6rnDNfrCgpkXdnhkZ0wPTp0mesxuk+Ujm/42q+MEajMlTCtts01NVw7f9eLsdyDe0aqW9y7" + 
# "sUVltf/i7ic7jQvVajKGTf7pFbi3aX57d9WsPdZZRmPsTAy9R71tDTIqWGPkl7Zx9jDtWqfaH3rhSQZfPu/ruHJjx0WnyMXfr3w5" + 
# "N2NHevH+S8cfkZYfaatyaH70YecM32NT3Shr59l/G2UkOSx3Rs+lLRqd5XT+YvZmR/Liidd6x5cuLmjOSZ5r/XpK9PblXiontBus" + 
# "VWgX37/yNszLqb4wfPvrDiXDn2Ip37zraJNW75tYOjzLh1LV+Oh8gnmY4lGVoJ0jvYKfOo9NXn33RlbOqSb3PcLHBx+suagdwvQn" + 
# "PJROI1rIF86y0aXT384eX95yF3XMv/tuhNWtMuKNm0EGHNeLNXcjpk1sWaviueh6Zcoq2VPk1acLNhGeey70DmaEdRXlP5i9R7z5" + 
# "1Lu1ctW7Gi+MLAorf7t8wT77van0jhFLbHUu7Tinkdp6p4e2Ovqc1vB9kdt1PSmO7t/iJsRO2H5oVpnCiZrnPq+TxR7wqAdnmGye" + 
# "v+V0kU+qt6Pp6ctr9BvoTRaO6IupScFfxWMqTxXlvAtN/HzqmoTZzgtqkgZPVeY98Xux8eXI5d2bXRyurNMJG/ZsmlfguOpDFiO6" + 
# "bD7Lz+u0Ozdj2yIiiAtaYCtOEsUFq/uUvWvoARrPdp+5bVd+iD00Lvy3drv/Kiz838ejQf2CqOAe/LcCw5mGnzql46cnfV5dfNg0" + 
# "szNX7zaanbXw6e26B6oTDmZdPkO4+WyFsQKXlGCafvmAYjLd+7K8MF3ZTjN0kkQXGEjqGKOXFfFOdMk84d6edjvpoLunZAQ6I3qe" + 
# "jNOvvPCe+S7+HfOx8eMzuos2W6aWbgxS23/Ma6+j/Fz7Kr1jG/e63nfI2KsRdnLc3Gkzy85uU6qX2vZ5+iqWbfTr3brTrxm8k357" + 
# "tl7H1ZVdErDiYvxINwv2+VVlV4hdZzJIKgtk/GnCghHzw96PftFD/GY19eSnqqDWp10U/cOnGiSnviFsj88pdZ1098ODc8FTJR+X" + 
# "qnVd4qWdXupxUPzRI5Ls3Ymn362QtNbI13wVp0Qyerqq7P4SqxUxe2Tao0/nT0pxE95h5RotqNLrHJPYM+mUYlB+fbBQnXj33YKa" + 
# "7B2sTs2JeUpzJeZ01M/buHuD3zYtqx0678IE5GitlZ/fDV+dee/n/KziTR9klcfZnFQ8lMhPrm31sJm7OuD6lbz5TyTs9b7cs4xq" + 
# "3sIOzC6MKMy83hcYwsGKhA4KDL/dx/YHhnTLtS6jjOs8ai4VXRlpp/iGsc9Z+Z8GBjF0GB4YlFCFX4FBQpwMd7pi6AQ8Qrih41F6" + 
# "4bhCx2z7vxMhoD6K1HFggFg4IEBw0FjUY0CAsP87AeI3fP9v4kOozcFvX7q405RLO6S1nzT+2EC49YPwbqNZtrCrtMOu916697Ti" + 
# "8d5SZipbX+X9uMzyPnZ/Qqeqok/X+dWRTIEZ784BSvdcBTFKYsp5VkvJo+2GOWL3nszY1Xzs3ombz23vlsfWjrh3I0JBKM9NuP2l" + 
# "uc00p83r9vEN68WlWrqkalw2rZmZ3miTWHAtzWXD3p41zuHb99cFBk5Ie/1ZLfJ23vwf2354WjxvG5atffs87ZbzUf/QY+vOrciX" + 
# "LOCuyid8KnDd7f1Nefj+rTYXuCXfm84tkX3z1nrvrPxRtqrhZP6DLgtzlXnP8o6NvMUbc7Jg086fPaNGn1KbMCJm2qvyhFkPsx8f" + 
# "iLg393Wm+jJNi4zPy47nGVXojaawiM99zviMVEDb0xeIt7jkj7xD65Je9yIlQWar9vB5oUsIXSM31h15Ut3xQr1o4ubRI2Ui96zl" + 
# "Dz//gD5GiXN4z9hhycJDWpPDJUYGi8e8Xaze9fxNRPyeWIqN4Ah142H+PLVRF33nVk32cAluW3Uxt1dp/uaHb7fd3n7gpfsexcvK" + 
# "0/xdNuwURyiXX2m9HpHh6PDolcel92bIGKU6m0VbX+4fQSHX3qiwkZugMak+fFPshcsmARb6j/h+idn1H3rmvpsnrjkuy2DUhprF" + 
# "yRtdZB6HpMrtrVJ0sh+zuXmr6Qq19EC3vcnaBVvXp04N2RPI7J08XrrHs/1mz8sLID7MAfHhGh4fFJBdJg5sncf3i60pSw8lTyw1" + 
# "HBog/kv7dxgfxoCAMPZP4gN3cLdqqAp2RaQkN4UZz6NN5XDnxUezuMy/kAdFzXF5RvylPNC0mFw8dPyLG5rbS/I/sXcFJH1wkp+Q" + 
# "pCjh2JSXHhAVdnB7Sfix2e7t21PXrrZRMq+bcajWuWjmwQrfgFrtTZ4/vfQtc1PP+4mrnpJt/NncQDV29FR4oq24uME3XMtn6avn" + 
# "j9dNj13WUVrdI3dpqZPz0eImoeoba63n2g4LVZNkF6td3ZF5YK1QkeVMrl9xZ+nuwIvpj2fbz1mfOnOp16fN2+wSV9udWP3joR5d" + 
# "79hSl7DNkmIhe6btQ4IPaml8e/N6/dPjP8SV0rwe7Czm6ucuy+JXWE8l6rRP+Hi+3FqLUxRUqxLp+LN03ZYZEU1Xdqbd8A09aDX1" + 
# "7kHHLSEeip0n1t7yW7vgaoRv1XOXvYtm3eiMaY6WfLApa0Rzx76zi76eHacWTUiQsl1Vkl8U3tN16Yzk6YOJwx8ta9knUX81+4Zf" + 
# "4LWQKeduB82sqShL11IgHrJVXpQ/EZ0pxfA+dWPS9aPfnmTXDjvre6+lcMrwsJ3pEfviHH+22W/zual7x1IrXezxzfHqGbzumsDm" + 
# "ZTaX1Vt8S4szcppmeu79Ud1mEvdkcoUU91lemNJMdbvQTlYHZ2QeO6TnhlOES15xZOsCxQc79W5fN6k+66+4u7WFZMQzuTNVq9uc" + 
# "cX4iwiwWR408Gt6XVMwziEPE3N7dSz/idKTnamuR2Kjz3Wa3TEenpI2ZftXk/rYJO1cq6n3N3nTqqvPOEV885zVdStgx16ovdK2E" + 
# "m4lBoeu3h5b+0LUsbMWOkWMj0o1n79hsUb/ihynxxqTBoUu8ApX5FbqIKIJptbYRLA0+0HjjcQucXdAx4jLYne0xCwKRAKqM+mMC" + 
# "kaCKxYR4EBQGBhZXv4BfFzpEnJcuxgucgwodsu3+3ZOQqwuwGyzMJQ8Ic2w0BnUfEObs/t1zUB9b3j+LcmCXR0wftyubO1nvC3Of" + 
# "uZP/8paXm2snKLmtW5J7zPz1+febx9w3Xzu/eUb2xmvFKpuG3W3qbNp0R6rU4+WFXrMOC9uYc+N0vU6dIi5Zn69z5qCcrm/6Cn11" + 
# "qx3X9RPqtEq/es5dKh2YV7LVxiJ8rtstJWGEdMOCUjP2pdfyDzbqGuSvaGFWPF7TZB2XNCX3uOBYxJMJbtvctgYbzbfa/7icf2Il" + 
# "q+jMuam7FKbK6Vzjt73p+aQ2TmzkBXvtdKLbOtVltk+muI0kXJJRvWgw/GHjJLlXAXVzU9Nd4gVlx6XCzJ6tGWvyQ8b+cRNXZkTz" + 
# "vgTlpfKsWQu2Md7fE8uMSxTrfhWUmx1ds+vu1PMqey9Z/nSWf7ynILHnhuvhrGzfuqllNidzFqxUJpYJSK35s5sfi00+qnqOO79U" + 
# "WZ4VuKDa1s2gOdzwYMtja+tHRfN1hnUtfsbbOOsscXrWkYcHs2UUX470fTE5lqU3Qkxq4wWu4leWR6v3tbexr2eeLBEsiyw2CUw1" + 
# "Npt9VNtMepe1++eVBstBlMkAUWau6BRic7HkXIqmfevO449trl/lRw8NMunLBrj7oAALJezgDty91ERmIs2byY1nLrBQxnZ3JAkl" + 
# "aRxBc2XxFljooFp4AFAJjGbSggLc/QP9gwICaROZvEQQJQacH7A6Lh+ED/+Agd8GWBw2zYXPi+ZwAb/fHVxsUQsL2//cweVPLtL+" + 
# "VfRZtrWx3D1qq/ZjYfnw9E2BgRUpXuTNtdNUqA/y5N1OuNDTE5U37rvzIsG0hhIwi1a/1mj07ikh+7ay52S7WUp7Kpgx74yw196/" + 
# "sdbjhv22ghzH5KemSkWLx7bsvnv1wY7qks7mtHlEwZklDQdHjqSQvperVy0cGa2+qb0s9fFB472PruzXmzzi+bqpOXmUt9mEhTqO" + 
# "See/58sSDiau3XTwZHniuUuPbaNjTYw5EYLnF9sm695oZ7fJ1sxfH7rZd9TnNFLxz2HJ+i1Xi46aC71NCrXHW09L7UkOmPmc7s4f" + 
# "zleSYvPvLZ52/qfsV+v8yqfrOZdl7G+MSL6370Cec01MEV1oUNJ71Z3xCSX9mFM6fObF5mMl+hs/FzTVXts8+eLla4eX816z6/wa" + 
# "HuejlywF95E0cGCy3PJtwfp2zofgWQZbxqJt46+WaMitLaWa+YxcdTp6glvXtzk+tR9/5m4N655Uv3tj5Vq1WIGSfsiY2UsPSRWU" + 
# "H581Mid+n8fF/cr7N124w/fc/LypUed8hekFTWTLKrl5m212mpXv1zQmpe/ttT09bIv7qraVCdpfZqXyr5/LaVFYaeg9sna85vTk" + 
# "E5zoVeVzKrpnzvBUV3+pH1J+5vk8s1bGlUrHzphrs/aEr7o3p3X41dHMnQsWrvQ9g0qcfL5m/aXDck9im+UnU9b+fOERtV1W58bC" + 
# "iM+68iNohqOPPOqLPqoo/EYwMPoELLgwbf8o75uBaS2Nmyu2fjgmFnl9QPT57YXbP/k+8NvrND88iHihnqh7oWuhS7bzgCACfxfM" + 
# "gyaH+ftfBgjsb5D5/bI+LJSMGRBKTNARqNGAGKAxMAYM4v67s47ceabL22i3spc7Lt9RWPqi1MFoRfvihzVqa942drpeKsqyu546" + 
# "DyFNI9RbTBZuuDdhwojU3Zma0WaUqJeV05vCEryGTw69FutaNLrMqePmhzqt/X6v+N+zHcTM1GOuPtMffvVgN011W3eIXYPMgaDT" + 
# "d3Y4DfeLkIhVI7eeNtrd2UJ3O3Sz4PSSzXdNg1LLX9jcNXDqtiibPs/ljo/H6Kf6/FRi9qWOGOePNB960SadJ7NyjljGOqt/n/JQ" + 
# "GCd53Xn2WdctakHBMzhyFs8dpphXHt+3Vt9DZ879mQHTj969Ix3jcvhIqHnpk460GLFl0cXSxFU1AWeIG4YHrju0geoeuCXu55zP" + 
# "vmfTt92wspccNmNqa6qt7b4TR7adtVwVMOf0cZNnG9OmWS92unBL79GqbWHxsQapmteeROj3LO7cfbYzosVj8/f88d7RX7rfv5II" + 
# "KxZy7sx+c3bdoeEmVzcRNpOCGRNVXxs8lzgruWKT56PHnzo3mhgXs9Yangt5pPujNe/Up3kn0vUZa+o+Pp1w56dRu2X+0Yd3zkye" + 
# "ctf5XezIN1dOSVLfPn1cVNhuOpMtNC6dWFDBvC8wD/SL5Ni/fTlrBv1Lx8nHd+zs/bvSsr+sD0vWHz1OUqyASq79NmIRv3zvfGmJ" + 
# "3EuTjlYrJ65xUh2FKu5cc8GZ9uTmTk9elhS5ZewKqzeNyBahieRd42fNH9YHOTmDKHQZzSCb9Z11SgUKk303HX4eeVG7sTRSjTtQ" + 
# "Z6T/Ix9J/uRSCjvtWFigNv3fnG1gsS+opO/tO+GQleTsUJqN7Viahc1Ymq3FWCwWSos+zjuCjZ4S0SXIQhv7VEeiKin7cVkJ8Pv2" + 
# "JG5UGJuVjNnTgGEAWtEwKDJUGEwDOMDYaFPCYpjxvwYoQxX9HwY0v8CpNJ9At74asT/U/MswVaIy34nSvd+4Lvl4l0BZaebey3eq" + 
# "Pa6HPDxVdGRusMr9fQ0lL1Wb5DcvllxQtCxTd7zWjmPp6zV8yj7outC33QguOLnhmdRM9WTDsO06OlJ375qbtvNYBU921U975Fqn" + 
# "st+T7qgQti5k3niH1N1PDl12WJdk8mNRY7LHre3iW/VrSft1H6297vlEo3KT8fN9T1X2ur+ayGcWfHjxXiGJ+mJ/zZMi83Fftum8" + 
# "9GzIGtZ5Is3rTLDeqg+FpCONM8fqBQdZ9JC425Ljn58oVUns7KS+f7I5K6lK/WXqeQ/bYWJXEl1obZfTbONMVW3kFK7NDNm9sEjz" + 
# "nKa/eeCt1Vsqyre4pe+K5nQEuhys0VcNT3ry6qPLLPe2OfkGD6deXSvL1lxfnIEYFax1fBzeonbIvUM2dJnrSZ8Hh4TrKZLxdM9u" + 
# "g4yvNcTx9t3nklt2XXuTM2d96cU6C8uWlT5vW7MLy3burulhKH5Q6RAsfJa9uXD1jy8PvNDM3K0f2ig/v9h+VFIfkziuZ6J4Tu6J" + 
# "2i0zXqlVdWyJmtLyfqEZ/9Uq2wsrd/68mXTE5prVyRP7ZwV5aLXpb8hSOhWk5e9NPXHy/VZ6gJHeo0e3UVOG1sha758hHO0G/WkR" + 
# "K+5wAj8qG/9IPevZmOi+8O2d0RNmvRtpctOdUWo/Edj3E69U4y9ZZ1NufazVOitL0Rt2XO2C3rDTEao7R/8KU2UgTJ0YFKZ+e4HX" + 
# "H6aYjl0l65fMclOs2KJ7OTPyLeN7kNLgMCWRNuSQ9NubPS88Ro1H6YNPSOKEv3tC+s9dBLq6uAf3nZD+kxeB/Xz/5hEJXs1oK5AM" + 
# "UL103Tgmj8k1ZzPjWeH0eGjdTNswfgQLi6LmYfwhThE7TtkLy7d2X8jbYF/bxLGiZFjcJr9mHqSae8g7nXsoy67Wzp1A3p7X8vCL" + 
# "TNDC+p+ODzfkoAE5GXNfMZPXLhmusDbmrmKQ9miLHRFxOSUH5I/wCVZRwzqCb+7T8R6f12g7atUkv549cqZ8+qv73+4pcB6t9Lkg" + 
# "+VNqxafj2h6GIffVVB49/55+PUfMMP6IgaHxm7U+Se179CPH6vQGJyzYqfI2a1Sa5rg478kf1zY40NjqufIun1x3H0CX2j2kR1Xk" + 
# "EwpJsxzVVDba31iqfczeyd/PQJZ/9e6cl46vpb6v5oc8tMz4YqQ6u770QBcpL59fJrP754NVKY3Bcx38zzyNOqmXjNLXp13sTN5l" + 
# "f3qejcqVYWuvlEmUKs7bt8F4l5E30f9TVO45od+x1OLFY22n344+aBHo6HzSX+N6k/2e3G8zWxMXvi6028NXWKuy4cXye8MffRd/" + 
# "eLdBpyE5a2dOAY/UdH7rq2zfpCp/w0SdBu+a4K/+7ld6b/zYSPy2qU1MOuz7rVR5xazXcgSzjbOyLDLErUEwQ4kEAjhb/7fC1O8i" + 
# "ZP+vvwqTUPUBvxKTsQC7wEJiGrID/kxM45fOSIpZyAz8eRk4nvWXpC3k0IG1KkB7fzUkWQAvwKq9JH5o2SXak58rcr33p3xpL5Nk" + 
# "DIk3pAwiEm5a7FGWnru18Kg/KSD9fm3sxanEnudfde0sWp4zQqvshk/epLDVrNFbcyrlk+4HM9NRJhfOlryfWDluntfCMaExJBvx" + 
# "+ax8Xv399VHGke2J/iqcTzdjBYwtcuNSOj9fl/347UJB6rcu29oH17uLthlKhM3cquEcHFsdly43bcaqhuxpOZfn/3CvW1kTsblq" + 
# "xfpjSzzzTS2XIrkL3lYvifJzJHhqc0pXTfKeeLZ94YIViQGt006/OLHYWjfB/Fp4qNbDrBUjNz5WOO6rnx6ob8C2RDdteHK8scbU" + 
# "6JCl72TxM2c9Jk1dtvZzYJjl2pdX/Wx2moYs1X68weaNcn6Kr0y3zMmT7yrT9B840CaRb9ftP1qxjEkw3RobPc3pMX+czOZXEzj7" + 
# "RrVf1+iwve5ImpgrtWZW+uU827RupdRj1Fqi06qnHhF3R3fZHzm2tlotOKY3vLrp/fmm0b1LnfLk993wsDF28bnscks1eKdlTYD9" + 
# "12iKkZRdQ5hl3oKgPXbrGoJLVgTzOv2SdDeml4gVfGo2TWr4vL3B1vBI29bwmTs+Jy7iCfcGz9qgre8jPa67bh/J+vQ513qT82GT" + 
# "DTVvxzupaNxHH664+9NnXPZT9VdHpc6PmPnN/Pb5VL0dsQr0J0+2v7pwtq4z1VGH2OlptXzhvIi0HbsUrdeXJ24/J8w6tPvYoYRi" + 
# "1i7vrIg9ATrhR/cadXbuyBAzQDPEdPu1R9wiQ0weoGSgjcz9L11b/8l9+exsBoEpRiISgZUsAFYywBak+3+PSQCm8KuGbEHF9oSW" + 
# "6Fi4CUQtpqHOA03BkoSuvvZqlRNptMGhb0gh/W7SutdbPte0qEXvO3bj25qQm6XrvW+P2e7VEL3AriM86HiSot5vzMQ7zLPccHZW" + 
# "mbS4bqmeW/nsHwfWj/6x4dC9EzzeyZtb1Ck83sPRjs/D524Nnvr4akGz16lx09dUr/nx3eq13zuHBP+Ua5fjv2zMMV+eKN91hbXD" + 
# "avuYZZGllQ3HfZ5/e3iYGlvKmGgfLVD7bl4X8XGpF+ujmLGXTpxKibNZ29bWzMA6E72OozMptCdzFJ7FBnWfWRZT3XrhpFa0ql5H" + 
# "UKxvzF7D1rM6xLSDrGBBhrjqWgkS+Ulz+RnfKc2qegbfanoig3Mqvx6hEA27NyU6rH8nSf7s6LBlRVMb54XBzeXfbOlie8gfoi69" + 
# "uzD6fky2aryt5lGTwG+fxhdPPfJ92/zmbaYjcxquOxCkDlPG6rN4V7R/2rueIy5szJC9N/sExf+DcrjQg8cobtlyoPbZgfNm7333" + 
# "JlHIgUfY5jedDOec3Fc9XLpUuqx6+7S6cmTScr8jEdaXrlnYJVe/X3Twav5cZ3Za6STfvZf5MZ9eXJGYseeEyWT+PCWFjU/fJq/i" + 
# "2vuZxL0eOe3N6XOeESV2M5yKK/alm1hM7M6MLmoKbn+jpHmidYVkhP+E4v2ta+zJHx6wXz7/QWq7l6XwUaBxzPejV+2ijKNjgwpf" + 
# "vHKw2q4WaUNwtm2Mtqd5VpYuP2r/xuDhKwsT1DT+9JWnKilzNHUjzCUfn6MeJPiYeDa2TFB3eehHW080tjyYmz/MSMBY8TGn779f" + 
# "+D8=")
# 
# $FileMSI=("7bwHVBPb9jg8CaH3jkgJvUiZ0HsPTUCkCfZAAkQgwRSahaKgqIgiIKAoYKGIXQELYhd7Q0UpgliwIl5FbPA/MwkIXt+9et9931q/" + 
# "b7HHnZnT9j5ln13ODN64LtlVvl+xG/oBHCAcNDQsAvFx05gxiIIEBGG56aHh4eGR7OEJ+D8FP677BEzABEzABEzABEzABEzABEzA" + 
# "BPz/E76BGHCIiziIE8sjMT8/93kCJmACJmACJmACJmACJmACJmACJmAC/u9DAEQHFwvCQ0SIBu4MKPm3zg/kIN7Rd/7IucFyCRE0" + 
# "/ySn2H1s3XXTvG7sj2rH8CDlkzh5vFAgxIbiwEVCeXuBXkSCHjHQHBZEBc+0v+CvC2Ex4uAuBnG+PfjVfgtgOXcnz2HHx66vnB8T" + 
# "a90Inr/a+jtIQNhx3zz8ShtBgGm4Ef6XnGHX/ba2Ltruli5KLmbu0W7aLr/OXwGMHyGFnNf8Kv/JAGFoHH9HKUddopXLfmfd35wD" + 
# "GcAf4SvwG/yV0H5/5/+JeM29ynmQqPsP+qDA5f87868MUH+Uv4j7ANHEbZWzpSvD7df5jgBYfwyynohM/yp/FYAio/wD3AaIj133" + 
# "/kMJUATyxwtxvsP5Vf6qAIN+5P8PJUDuH8i/GsSZAw7/MOI7t2iipcfvcP0OImD+hSDOfP4qf3WII4Mc/qmOZGdjF4t/sPdH+AtD" + 
# "3797+pU2GhCyb0b4O9q+c7Vy20/8x/x/e/41AcZjRvk7JhJj3RY4HHAz/mf6DyMKcb4F+1X+cwH2/sjf9jFR8/8j/Yvs/TbuBuSF" + 
# "fCEmsDJuAKMAsoDViQU2CUnRUAvEBraIAqxj0k9pGf0D/pHQ9/Xn/VvOfw2a/4A/oi8MDH6l5q/B7/L/t2GC/wT/Cf4T/Cf4T/Cf" + 
# "4P97gLhhiO+GxC9IHIn4BiPv/5GYDvkGAPGvER8XcZkQXw+JtZGYWwKgJEApgNIQx6eRhZCYAILkIU6Mh4T5ilw6PyL+J/laIE8b" + 
# "oA6ExPYQpMetMwXcEZfFEEJ8LggyhjgxLAGgCUBTgGYAzQFaALQEaAXQGqANQFuAdgDtIeRvGyDIEaATQGeASLDlChAJ/xA3HDm0" + 
# "QMIRxB31AugNcCpAH4C+AP0ATgPoD3A6wACAgRAnpgoGGAJwBsBQgGEAZwKcBXA2wDnc8cwD9/kASQDDAUYAJAOkjJmTCZiACZiA" + 
# "CZiACZiACZiACZiACZiAfwuGhkG8j8X+9FygK3Pru0/ToiV2rReApugcvI/E260YTvyPlCdxzw7SuOcHZdwzhEPcc4ST3LOEFu55" + 
# "AozhvPt2w3DOElgYznlCGpfmGgznXCEfwzlT2IzhnCvcwHD4PMZx3hsi5wteNCaLFBtLYlHpNLwbiUUKJzGR2BkpR84rfAO9gihM" + 
# "FoXBzUP6FUZnj5Zz24+Wo/F7NJWJp44U4MlcqvgIOo1FAvl4VjQFH0uPokbgSTQyWo5nUBayqQwKGc+ijzTFj/I24tAWRvmxKLG2" + 
# "BNjUlJOHnG8ssrI2d7Myc7U0dDe3NjU0IxKcDV3cCLChmxvRBTaFYaKZObyEc04BOVgsfr+vDTP2GZnz9xjO3GO540DOSGZQaWR6" + 
# "IhM/OkZ8qK8PPohOj2VSWHhdUyOCmRHByMrSxERvtO0/Bb6fXELgUkcvPfTSR68po5fFD5cHenmil9eYKwhcyNttYSAtokBCxCEJ" + 
# "SBJIBj+QIg1IC8zh2F8cuBtBBMgMPFtAVpAt5ABmzgVyG1fLCPKGfCA/yB8KAHSCIAFwKYxeAtxfgdGn8bkKY8rHpr///ljvZ4Dh" + 
# "iPzY9J/g6/Bw6n96xnC23FhI+1nez55/Rpfb9sf2/xHwoC6iO0bSY59H81K/0/vxeWx6pP2PNMbR/wtaozR/0of/BqzRX4t/k+Q4" + 
# "wKR9//0rkAaXKvrFxkh65K71wy9yN0bPQjmtkNNOJ/Rsc2wtzncfqkD+EarSo3SV0V+5/2JEPwcZSBZSAxKjAilBipA8NBnifPil" + 
# "CWlDuuN+DYHugiFTyBxyhywhG8gecoScIVeIOK5WMDQV8oWmQdOBxp4BhUChUBg0E5oFzYbmQHOheX/ij1+2fFnvsqTM9ky73LLc" + 
# "5uIfyznt5/9QXybzV8cXyuU+DyKh57jjeXM4NxdvLoL+xJkDEZBpGvlv3/L/Ff+wcT2IgCKhKCgaokIL/lQ3Zlzflo/rXVvm8Qyn" + 
# "LIEV8RtbNv4+//noNw3jacsAin/fPhaiQfEQA2JBCcCfiIPo0EKICbGhxF/8DpEPtTL6qFXxQO1H0N83Gtf+z9e/Zbswadg0njRc" + 
# "Gm8aXxp/mkCaYJpQGifvz79IrR/r/7wWH/qM2EUJYAvFgUUUA9ZRBFjJP9tEDWAVOTZxvEUcX+u7RTQCveaH8Lvxu3E5uPW49cOl" + 
# "2AJ86TC4PHcjz+N/sZmeoAS33nO3Z85wLi7ds1QG5IP7mFrYHbh0p63DpfhST0ADyv1x/oNI4bGUoOR4iis9lh1HmxdCiqWSUa8O" + 
# "PLEpfv4MejyFwUr2Is8LZMfFkRjJXrRIOiMOreJGYUYwqPHIYyCF5UpiUaLojOSplGQOMV9SEocIGziKgA0oQNn5UjnEvcgUGosa" + 
# "SaUw/EhxFDw9Es9CikcSESiRMFu/GdEU4PkxUPePk4kHjiKNSzUMkKPGsePwCQhNPHC46IkUMuD950x3OgMPOk+hRtHwMZRkA/w4" + 
# "vogLmRhNjYjmeJZxbCYLH0ulxXAG8710DAXENaVRIljMIEoSy9YdnRcWhWwbRImLB74xxdaVTiNTkfmx9WBTybb+JFa0bQiFwURy" + 
# "fEi0KDYpimL7fR5sXag0MMW2wfFg0l2B72vrA/rNeXKnxlJooL8oEaatMy0ZpTaDGkt2JTHIo8UBlCi0wBX0nx4XSGczIkAb7jLa" + 
# "upLCqTQKyzYwms5gRbDHdDrQzc0HHQbiKkeBvrjR2WBWRlJB1DiKGzIkN0okiR3LcqMyAlkMKi0KH8Fdd6QxEANkPtFZR/x1EgtP" + 
# "YlDwgHccFWEyRmK+L7EzOY5KIyZRQHcogcCfp9AiKM4RSJ2R9SGhKY6Pn0CPoRjgKVRUJKg0VCootCgwKjydIyPRIDpAvG43Hx+j" + 
# "0QWYhjIlxeIpSfEMChNZAe56MmOo8ZzYgsuGGomnICMA42IiPEELdxLw3Y28IjncvlNgJoPQJAmPxi0JyNYxGNufRCqIRljI2GmA" + 
# "lgEIVlhsBg2ZMyqF6UIicwaJRE9GI+P2Y8eFo6IOZo5M4bSlcHrHBCsGhkjmDJvT9++9ZqITDXobjnQQnUuyER7vQyElUPDhsSRa" + 
# "DFLIZMejfec2MkKnPthrdNbJCawfFoIjRpye+jOoiAbg7B3auLUBaUSQYmOT8SQgvCQGMiN4JpcId4OxabEI73gGNQHMB54NpjQI" + 
# "DIDGjqMwQFAXgbIaXWyglAyQDcakMlnInAFeTFSaQQwYQeIwjaCTKdyaYA8xQLfoHOGKjCVFMY040j92JyD8OJ1hUCIpDLRz9Eju" + 
# "/KLEuSmEslEQiRFFYY1uEWJSBDI3CP14EgOMH6yPAVimeAqNzMTTObKI9AaV7bGjISaxQB0KGdG0zn8xYM7CU9DazO+jQyR77MBG" + 
# "OomQ424iI0QBjF8gOs0QmalYagoaH8dQwIShWg2MBsgOdVTtIEsVwVEMQGQQLcmmRdDjUEkBTSMBZSYi2EDMQfVYMirvUWDBgYi5" + 
# "gnp0GqA0b/TJfYyCHJllZAFHK3BGiYT1DBAToyNBeKBDQLb8iC5D7hw5Y6P9oDNGYnzu8seRkhF5Hx0l6D16iIDkc08N8CS8OhNR" + 
# "diihxbF00BHkSR0sIZWBsgwETRFEZhXpBzId4cnI5tdFq1M5KlDPiKu5uTc8k6P/kG4lcLJGJssWj3dBt1wkOpc/lBqNaH4fINkI" + 
# "UzIlAqxbLD6Wm4/3IjMR2Qb21pBJQUQNCB+iluLoDFREgPKkUYycWaAD4WCvMrlKemTMSK/CqSyurDAoyEIia410FhkfabQhXjcR" + 
# "KFJ0BUY6wbGYoFcUEhAShEw8nUnlKEZU7gGlaECPqTeiIvAoDcAjHphCRMsg5OIoZCoJDyhGIdPBUVuo8LEYpIiYEXHjFBhxT0p+" + 
# "UD3c3O/qyReh6UZlxniRx0k6d4EQ1qM6c6y6RFYB3fRg5pmsEWqodI1qKBpH8UZybUgsqMiZLE4OIlQIdyOEPbCmcfEs5AkVJRu0" + 
# "RQKVSUW9CLB7kS3NRpUh0HU0ZPG4yoEM2owIKWodwrmyDboej1JFq4EsBtDwFBqHMxnlRKGQmVwFD3YBsObI7uNMoxeiGuNQNYEc" + 
# "gHG1AypsQEqRfTrSAc6yIKZizAZHdwl3RTgGbES5czYqVzWEIIqG4kMKp8QGoVMEHr7LEnlk5RPQakYjLgdSNZ77DJYnkiOenKM8" + 
# "jhofVblcmUB1wYjpH2lqgGcjTlEEciAIdgKTwuKo8fBk0BGgrhBvAAw/lk5CBIrrmnBkGVnBETJg8v0oYD+i7iPSAHhqINeVzmR5" + 
# "0YCUo3oEkQwkB0F3YLuRPK4wcv3jkeT3NtwM1KD6AwkHcs/NQqgxR5851LiSzjWrwM+iMqPdKSTgHlCY3CSYPzI7guVDjyKYmlr6" + 
# "gpUCJJGjTWJgEDFgns80Dw+iG1I0au5H+sZt6eUGHiJAu1G9ywymxY/nBZxFKnJSGgzkaeSZ29xvWtDoCSbZ2ccnOJAYEEjwJdHY" + 
# "kYh0MyiMMDqbW9cVGKpFrkRLa3NLK2dDdzNzc0Mz2NXV0JlAMDF0cSeauZq5WRJdiM5LRkbF1XTIgewIP7Dgoye33DyupiUYwUZw" + 
# "cHwUA6wtygrmguFPflAA87Lkt+JQXu4pLA7c+QAKQ7IgjwfCgLsQ+JVG87AgBwsJABTk3seiEHpOigHxIAZtqQIQA00GFDAoWgDU" + 
# "BPgBoDhAHOCA55bJgLiPD7R3AXmCoHQruAuANB3cxUGZNEAkxgwEdecC5AOtRcDdCH1G+oOBbAAif48yA6UtA+J4DOgTp8waIKef" + 
# "GCiC+6wF7vygp85omgdy5NZPAHdvgHKgVBIgLxgVwsOSS9+CW285t30kuCNzo4HSEUDrOQCE0blAxoH0FRkHD6DHA8aCQfuOpEVB" + 
# "O3GAYlyUAPnIHEqCZ0n0PlKXky+Aziknjwfli4G0R+eTkxbkrgHvmPL/BDWVMk7rWqcKNKbNmPTa3PRQyIMu6m8JzgRMwARMwARM" + 
# "wD8AOMNAl09QP8sz66Mohh9blmEwCWTJYjEYgjAsyMc7RYwHq8gLwVF8QlP4MDhMhiUWgysLg2fAJmNyVGBNLAaLk+j/4a//sRho" + 
# "7D9YbQxJnAx0ytxbzv98rfGNPbmVN+Y1fXQY8i/L0JoPZ/DS4QzcjDIeQBQr4fl1w6H5wfk5FpUXV2XfzZeDRUc7jBEBXVuE9pQn" + 
# "GMcnjfVwIUyGJyEJAREpDwbwMoGrDXxG4J4jbh1BAhZDCvlF+ANJscAvJxMUYQUkR0hEEripdDId7+qM96HGUYE/S1CDVZEyHhEF" + 
# "Z2dnvCvw36mRVOS4ER9IYSRQgW8Lq8iLmhBgcxNzjt83EyStCCam4J+5tbn1TDhkfOcUYDmUm7R4IIhVqVH0UV6G8BSUl7TmSAnq" + 
# "h0fgEYcTH0iNQsOWADqdhQ8ws4AzsOpj5wEDfMUMrDhYTqwQNgNMdc6zfCl1nCbLaFhOA5u3qm6PRWatR4vG+ikO7UseEcqm02uX" + 
# "r+8JWHX4UWHnjRURmtmrhvukNtguOVa3qrGRN1VnUwzl9g4R6v7jXtYl/XG0msdly3QelIhO8X8+ddbBBrLF9qXe9tULd5EOMg/a" + 
# "CYv0tZnOeHLCzLJn4+Q531Sl7DN4Ep5+cYy8lU+gfo47aFZ7KiWpPc//HflCjSFu15kFL7qMKyvbafd6hx+o7XJqOvJGdMv5+1uK" + 
# "+853qlaLJBzUwZffPfot7RnmVt/LDL2C+JzhY7LXh26KW1QYTTNZx3KP8TCXTuQ1nRZh1GDY3USpxMUotC78fEXgXVx2scT+3W0O" + 
# "Bo9rFPad58ewozrjnkdEqFikUrNP1BAdaDPn5ZbPulwKZ8G9PAedzouKW12Nqgpc+bkBpnymX3imvH8Zi+pQezbadv/TKNOSOoGu" + 
# "NF5PpzcDGWT3qg/MfXwF72IpW5uCZyltnqF4Icl9cXxN/uQM+doVz+suiqUrOd2Vk9f7OnuzwpQXxA99jXeipunO5X2zzifl2fn3" + 
# "N75+vupg4i6Nt1iFe1Ffw+++WXSDjWBkcehsvW1HRHbCVnY33C3MF28++ubMnU9CCZ+X8k52upRn/vxOys3DqdCe6nU151IxmyX2" + 
# "y329QlNop4cP7fSvbFjUUCrrOIQXYTerz5QumLQOeq5453RWf8/aV/PeP8HyAC91WwZGCs7AiKFirKyBA9KXJlMmKaThUNjP/+rR" + 
# "Xr2+jB2pN+Dth2BlpIIYTg4nY/Iyr2TYvNDTWNfJJR5vsX62fOZTdNMoi2Mwwzgc2JNZsDiSlkbSvDAPuMHSSIYWTgQW4hMAWoGX" + 
# "l5+HB56MZOJxMrAUzMeHA48QLMDHF5UuArQG7IoUquLsYBvYqsyizCzLJJrFircxNo5gxBpFoFsxgoQ8GIO9N2brjew8I1APNhvh" + 
# "hsHgdGFtWHMkDWOyFLj06BHM+HEEf9AfPBkYDCTVVN63mlVS5NZAdT+8S1NIZPuqqAab9CbiqiUB/FU5qn5qmdbbYuYa4rOaJBr2" + 
# "JNsGXj30pdXtBN/92RFRLU5yK9yyGPp3TWQ/SC07/al7jqRT1ICLDuOcxiOslaIP/lEb5uNV92naFYsjT063qMvGBl34GvolFnoz" + 
# "VLTTqKBcJFBPld46aee0LR9rBV/MyTi/em9aZWO6Z8BywgOTV7KPd/rYx1ozW4QzrfFdmYrR3ZWeVtU3LbQST+VMkju30idyiXHE" + 
# "taJe6sNau6o5pReVZu1p/cOYdb1h6cC9ZaWSheEle4jSD1LbPb48PBOw9Slf8PPSNe9swqcff6UprtcSmrb8MXHRzFY4g08GzuD5" + 
# "ylW5KRp7HgRSC8XXNzvMfn+hx/FHlTvjV7WaEWzA0WpaP2g15HUOPpBFiosfp9Y46tTUxGRUnZpagOSoOg3+VcYGsD6HscZfMgbK" + 
# "PgBwyMBU/EmbYnKBNsWswmZg0qGrRa2uzrtoGVNeDZgu1TZ7nL3mdp+6VFqQQ5/23jVi6ct6KtRNn359+Loz/tipzCkBIZZFs1c+" + 
# "jEnYVh7XPnWhVvzmxxeLnbdCZ7W7n1wrvPrIlf/BdueQhpcKRVIb7VqqT63jLdu/45mhWzRp8+N9DNMrGgsPZT6j3++JVNSaLD5n" + 
# "bdJj3xvQHwmbJLpvPOq9ppCVvvzD+dZ7wf2m82Ujl/CtfIL9+OTsbaytIHartcejtH3P3hjfXWQQ1sO+nLu+YNuBMzifAKOkpY17" + 
# "5c5ZO33uou8KWNsvs2I6tutq4/zYJs8skf4SD+r9gpyGeod5atqad8+0PhLY9fHuRojau23qvfbnKmeWGazGRz0pbhE5fXD62Sk7" + 
# "QvZOqpyi7rUsvK8t/onkXYqzWqn8q6HJet++as69UnkstH0/cUil+7hMXR2uda7/Fz+GiMNxxmydU8809dunR8+RvfLwbV+1mEFW" + 
# "Zoj8p31nHBeWTzK6XVSdVVq3xLJHT0p2Jw0va9+guUtPaoNdUUhjspVQ2Py9I9psNliR0HHabCBxQYfjN4z0sFx5bAbW+IaQvYzW" + 
# "GG02L/S1DyGlguSSE5B29CBp46QKk01/0mZSo9pMAOYDN8RT+YlCE4AlOQpNCBYYVWg+HDVGhF1h5zLHMvss2zFqjMkRPVSLccWQ" + 
# "I4WIEI7IICL7QPRRfbZ4jD6Lh2mwx6g+w44hzPo9wvGWEbDGGMUoP1YxjqH0J70I5kHq3iL8bjHzUJEt6cpaod98DKNYey+Ea6sN" + 
# "BAdRz5e7ZyXMip630vWAk0+Uim9E3mdPHVjkPEnp+abmZoZ1gOvpOEbtTn0Fwt1rm2XXBSz92LlNt0y+OUNx+pBXUFX7wpcfz8zd" + 
# "aZapZW6tp+k95fWzYK2i9Vr+acXzFZWv2F/5phaRpPHpQ/Xb89fKT9tHLv16/lPj7PL0ypqzB9twq/Y+P2Pb1fZu22zfA2FuAnkx" + 
# "Nl+maAkq5swePLt5Uv8RJ/ZS2iY73qV+l4Zd6pcWdWWnLDB7MSN66yov2UPKN81k8af7nnpr5mdfaNLe+uKttOYQz+Iv3lfx09ZV" + 
# "+9VrZ/oInGltO5FgRJLaLxu8Td8r5KGjZcq6O9cys+vaiTt7O2rvrz+tHEoJwDwQTsMSJMrmWqg6Ob2e73Kk+w5sV3DnjY7prQbs" + 
# "tevBGnTX0813yDP9uvNkPZZcPrU4V7SOd93RohJMj8ci7xBP0kBFwf35O/m66t7kiV3Y3tqkX0E68npVcrVNVarTW53lVipnyxsn" + 
# "pT5rGcSvi25U0q6O3KrqIWBH/BI/NW7q1t1zGyQPNff4vEjhuc8Sr52tt2nh5qMVPqnedgZHz61Xv+nUTrCDH4clhXzmiz1VV5H9" + 
# "Zl7ih7pL/IbbmuQFNR7KxnT6Py5+or/q4yZn2/MbVEiKj2Z6BTlc2E3QGbD4IBHTb904e8sSLLALSsAVx3Htguk9gar1ToGTHu04" + 
# "dtv6yG7aj3bhf+Xt/p1Z+O/t0Ti+wCoQQ37JMBy7OaRS7zIr6cO6yj0Gy/pz1G7DWZmLHt6+el9uam3muWOY64/W6EoycAkG6ed2" + 
# "SaU4eZ+T6E2XsZ48bxr/ABhIqrnWk5NMeyfB/N6qwZfWwsF36kRWq+gMdjqon2rqo7xhvqF06HYcU12yySS1vjhYvuaAV5WdxAKb" + 
# "M2oHiqtc79lmVE0iHXZYMHNOw/Et0jeEtnyYlUu1in6xQ3XWJY03wq+P31BxdaXtC1xzmqnvRqCdyG04jx04loGTTRYJwPcW6Swk" + 
# "9Rk/HsR+MQ07/P5M8LOHAwLqe+puCoa9wmxlZte7Trvz7n5jSJhgR738wFlW2tEV7rV8bW040Tt+R9+sETSbVDD5abw0TuthbsO9" + 
# "5aZrYneKvIw+WjBtsVtvCzVHK/mMWr954uC0OqngghshvQrYO2+Sm7PKqf2T/fKlF/CHv70RU7xjo/8WJdNylTek1bzRSms/vNFe" + 
# "t+zu0MLMypJ3ojIOFoeldieyU648c7dYsC7w8vn8hZ38Nmqf7ppEdW2mBWWVkcuWXR4xDBFgReaNMww/9WO/G4Z0kzznKbpX3ZvP" + 
# "VpzXt5Z65VntKPNPDQMPrMgxDNKw5Khh4OfjRTxdHngqx0K4wS6wU5lDmV2Wza9YCEQeueI41kAsGmMg6HAc7D7GQNj8ioH4Cd3/" + 
# "xj7Ms6j98mmAMVOm/q2wcmfrt42YW98wb4oNs3oH6t9aD99N955Z6eItZChb+jT/2zmq94F7U/vlpHwGTqyLpKw2ZLXsEvi4QJJH" + 
# "IHHxCWr3vratmtk8dztnb+86cPfQ9R6rO0firujcvUaW7JVgJNz+1PXcIPu51+2DGwv5hLoHhJqdS9bPSW+1SCy6lOa8sWpwvWPE" + 
# "1pqrQUFT0158kI+8nb/w25ZvHoSe54pZyrdP4G857g+Yd2BD45oCwSJGbgHmfZHrDu8vMto1pRZNjH1f2xuXi756bVY1t2CKlVwE" + 
# "L/v+AMFINuZR/gH9Wyzzw0Ul24YGpxjXyU/ViZ359EjC3AdZHbvIdxe8WKawcjIh48PKg/laJ9WMBajYHp9jPvqS8Mv0ZL5u5wL9" + 
# "FvyA8IbHixNESpW1Y+YtxwzoF1/d23nh7WOFCr9NxvoikTvz2Non7juZS9P37LRUTOndrTQ9gl8/hC/29VKFgZ5XZObOOAGL1XvF" + 
# "i/ewY+SnnPZdcGa6u3PI89zTOcPSCzc9eL3l9tZdT4g7pc7JzAxw3riNDxI491TphU6GnW3bU/ezfYaQufRViyWlT2p0BHivXDtp" + 
# "ITZ10rQbESVxTef0AgnqbWz/xKwb7wYXvInhm+yQqTFlY/PSlGJnkY7QVLGqM1L2NuabukoN1sinB7lVpSgXlRamhoXuDKIMT3cR" + 
# "HvR4eX3wSROwD+HAPlzi2AdJaLueLU2l416lmcCK3Sl+9Zo/Goj/kf+O2AdzYBAs/4N9YIxnKw/LokdE0mIzKEwWPozOiGFGUxmU" + 
# "v+gPDBtx+qPzl/1BthaFwTEdf3NCc3t5wXva9sCkd/YSU5Ok+O3a89MDo0i1W/dFHJhPfLk1NW+dhbTR1dm7rzhWzKk96Rt4RbnE" + 
# "Y8hL3SQn9YQ/n1ydaOtQ101xXTsPyU5lqaU3fSOUfFY87enYMCtu5dv6C4NiZ1fYO+6vbO+Ve2Wm1KNsu0guSXSp/MXyZbvyeqWo" + 
# "jrw31rSs2BF0Or1jvk14YeqcFV7vN22xTlxnfWjdtwdqTmoHVjiTNgnyhO6cWQ2F1CpN+vLqReHDg9/4pNO87m+rZKjnrMxknzQL" + 
# "w6q8nPrHiSNmSvSK4CuykXZD9Rs2zya3n9+Wds13Xq1p2J1au82h7lL9h/Ju+eclXyT7nulxrloy91p/bFe04P2STJ2ut9XHl3w+" + 
# "7iAfjUkQssrdV1ARMThw9pjg0dpE7baV3dX8Ny5mXfMPuhQ6o/F28Jzmkw3pSpLY3VYySwr84DlCnt5116Zd3v+lM+uK4nHfu91l" + 
# "M7RJ29LJ1fF2Q89ttvhcV20xUUrn6bjuopDB+tgc1LXS4pxCt299ZUZ2+xyPqm8XnuvFd04/KcR4lE+SnqNgPa+f+paun08LHbxm" + 
# "T3bOr4x8lix1f5va7ct6F44HSO141o3TYum1hCl9NPI84QdRKvlgLfebfftOxmjEQzxub+6m77XfO3jxWQXPlBMfDW8ZGC9OM591" + 
# "Ue/elqnb1kqpfc4qqbvouE3nk0dM+9mE8gWmI6ZrLeJMjDNdPw1avpuulaQ15fqW5HTd+eWbCDfWfDPAXps23nTxnYRFRk0XFoZQ" + 
# "qVbWQlLjAxpvjt0CsQtszieCHuceIGCwGFCk9d0mYDFyqE1gAqMw1rC4+geOHuhgObRUUVogDiqzzbL+3UjI1RnsG9TMpYwxczQ4" + 
# "FiaOMXPWvxsHjZBl/TMrB7w8bLrD9izGdLVPlGoj+4BV3U82XZkq7bZhec4Boxcn+jaZ3zPKW9g1O6v4UqVsieKd9v72khahevcn" + 
# "TcOGbwlWsY0Oql51ddjlhQUqx2rFVH3T16grmJZfVk+4qlT/2WPBCuGg/H2lFoSIBW63pHvJwjeT6w1pZ19I3C9W1ShY00052bG+" + 
# "3Sw+aUbOwdUHyJ1T3ba4lYZoLTSt6TjCPrSWWnGsMWy7ZJiYyiX281eD7+UdePSbbJTTsW4b5FZadc5w08ecFZE7raH9oHWa2NPA" + 
# "qwtS052ZqxsOCpEMH6231PsmYtPRzhDR6apOkFkhQZ2bvMWz7y7PsvhEno9Pg3Oyopu33wk7IVt11mTIUaJjZ1Hi4DXXPZlZvlfD" + 
# "GiwOZyevlcE2rMY9K5jf1cEzfb9cI2NhvYwENSj5gpWbRleEZm13h5lZW8VCFcWBpY9YxXOPY2dl7n1QmyUi9UTf9/H0OKqaDo9Q" + 
# "cRND6jPV/Zn3pddxL+Yc3rd6ZWSlXlCqruH8/cqGwtvNiB/WaqwCViYDWJkF3CjE4vS+xsWTbZ5tO9hhcfkiO/pHI5O+coy6Dw4k" + 
# "SKOBO1D3Qn6URLw3hcGkJBNkUO8Oxy8tzMnAu1JZyQQVWIljAGSRz4aQT06CAoIDg/B+FFYisBJj4ge0jIF8UBYQOPbdAPI9kTOb" + 
# "FU1nAHo/C1ysYALB6t8LXP7DQdrfWZ+Vpa1HiFGlyh29R7TTS4KCTi724t10Zaas+P18CbdDzk7piTLF1S2PEwyaBQLn4m/kaRnv" + 
# "mBFaXUoLz3IzEfaQNKS06Ngo1xRfcb9ms6Uo2y7loYF0xVLL7h13Lt4vv7CvvystBrv62PKbtfr6ArivRxTOLNKPVih52ZDaUatb" + 
# "1Xa+Rm26Ts+GsOx8gddZmEUqdkknvhaIYmoT80pqDx9JbDzbYRUdp6dLJ6/uOf18uuq1l7Tnos0LC+dt8p3yIQ1XOaSYot59sWK/" + 
# "Ua+3Xpmyi9nM1MGUwDk9TkS2NltaiMa+u3TmiSHRz2YFpx4W0s+J2FzTSblbvSvfsTm2wqlXY9/wRaLnexj3Lbxee87prgP71Is/" + 
# "FLVfubRp+ulzl/asYr2gXfW/2VEAnzVZfQ9KAwGTyeYvyYUv6e9C5mpstoSfu1zcN0ksr17c0Ec/92j0VLeBL+E+V/4YyiklfZx2" + 
# "Y0fxqTz5uNXS6qHm81fsFio6cnCufjaz2v10jUxNSVML22NTT3uryomTBk2Toc25YjGbLLYZHqmZrItLrxq2Oqq4mZj7fG2C8qe5" + 
# "qezLjdndkms1vfWvuEyelXKIHp17JPzkxzmzPRQUnqiHHjnWE2P4zPP8Kbv+2Etzd0bk3g1/pn3RmLItedFa32Mw/+Ge9YVn94h1" + 
# "xnVJTBfIG3rsHrVVVOXaIvIHVQkdvKbx3rYR6yMHI+8IxlqfwOSmmTVTvK8HpXW3bjpZ+u4AT+TlMdbnpwdu/+T9wE+P0/w5RsQL" + 
# "9oCJZa5lzlmOY4wI8lUiC9lyqL4f3YBg/43bfqO7DzUl5mNMiR6sA2uNsQGTxtqAcdR/FuuInaA4v452a3hSfq5FcsXjelutNS+X" + 
# "PmiWX/+6td/1bEWm9eXUGAg3E3ODML13492pU3VSdyybHG0oEPXk1Kx2UoKX9vR5l+JcK4wb7N9ef3dVqcb/Kftrli2PoULsxUfq" + 
# "2hdrP+LltnwMtb4psiv4aEu5vbY/mT9OnvfZUa0d/d1ObruvFx1dvumOQXDqkccWdzTsPxIaZsU4t/i4Gz9UZ6dis86+jXX8A+/j" + 
# "VFGi0jk3e69JnKPC1xkPeuMFLzvOP+66WT44ZDZdjNBjO8Po1MHqPHV3lfB7cwJn7b/TIhzrvGfvPKP6zrdpsTwroyuFsbnNgcew" + 
# "G7WDNuzeKE4M2hw/FP7B93j6lmumNoKKs8OepVpZVR/au+W4SW5g+NGDeo+K02aaLbVvuqXWlruFxIzTSJ18qZOsPri0f8fxfnK3" + 
# "+6avBS7e0Z8+9j3lJ1X20lvmvzq+Ybe23sUSzCZciKef3AuNHv7jgmtKPNo63vcX6+lWUvM0G0PbVL89y697H3MoXd1z/dU/Hk5t" + 
# "GdJ6aVKw/0HLsekz7ji+idN/db5OUPz1w46KspcGc2i9uvV+RScp91YbBflH0m1eP5k72+nT28MdLdY2AQNpWZ8KSSnqxg6CPEXi" + 
# "vFe+6CxhH6laKMyfc3ba/gsyievt5abAUtvWNzniO69v82BlCvF2W64xfdUKbe7VE7yj+6jrXWGwvSOwQufgDF7DkVinfrXkdN+S" + 
# "PT2Rp5Vb6yPlGWNlRvhfeUnyHw6l0GiHQIAtvr9ztkCSI0YlvWokwuGVFrOG8RZWlniChSXeimCJ2kJh7nt7O+DoSWOdgwnK6Ks6" + 
# "nLi0jD/3TyOmMaJINGoKup/GDAPU5Q5DQEQcMaaBdLDZ8DNIsRTm6ABFkAGyGUQrvH9QGN4nyG2khOdPJX9rpvbJLrQX+FijezXl" + 
# "4MBqGek5VedaLrhfDn1QV7F3QYjsveqb+57ItUtsWiqYXLFymaqLUvmB9MJJPg3vVJ2dtlwLKTq88ZHQHIUUTdJWFRWhO3eMDF6y" + 
# "qEWd22/MbHO9Klvj4WQnSdoQGuNim7qjc/c52w1Jet+WtKa439rKV6p+BVej2pZ32aNz0qkS3Z7qh7JVxKd+bErRu8d9kknij2ua" + 
# "OyuMHD5tUXnicTNTsf9QmtexELXcd2W4va1zLNVCggmDOMaWFGbPoXrZxP5+8b7OTZlJZxSepJ5wt1LkOZ/ojH9+Ls0q3kDOQkzy" + 
# "0pzQHYsqJjdODjAKurVu88kjm93St0fT3wY51zary0UkdT79w3ku8Xl4gcaDsIt5orTJhZUZkFZRnl1HRLf8buJb0XkrXQ/73N/d" + 
# "WyggyHTy+KiR8bkZ62LzsTGle/ulV9nhhfWnrxJMutf6vH6WVdawbUfzoKfUO9m3qxc9ytpUtu7bp/te8LKc0nfPBYY+Wf0hrWCe" + 
# "6DDox5edc+jK5tlP5c+83Rw1o7tvkSH7aa5V09ptQ9eT9lpcMj18qGZusLvSc/WNmdJ1wUoB3uKHDveVOgVqqbW13YYNPJX0r3gP" + 
# "hdKVb6rPJK9poQf9IaP7LfW4R2sicdHrFuOpc9/o610netbb+IH93emVqvsp8/jiW39cUTouKqCmeFC+SU3xKFlum/GomWoAZurQ" + 
# "ODP10wO872aKYjewr3D5XDepk5tVzy2LfO35NVh6vJniT/shSPrpyZ4Xx0a5wE7jIyQ+zK9GSP/eQaCrMzFkJEL6Nw8Cv9P9xRAJ" + 
# "OZpRlsRpwGrpqvHIHzwY0ShMaoQTE9ndFCsSm0xFragRif2DUkTDKZveI6Ufm/I32lxpp5sKZBBu876g1IobuUvYNz4QpV1QzpnK" + 
# "uzW/+8EnkeBFN4bsHmzMhgOzMxY8paTkLdeWzIu9IxWsbEwoJ8dn79slsZeNMY1SfBtyvVrF2yW/1WpK7jT/wZ1iBmynp/e+3JWk" + 
# "t631aRIcElrz/qCyu2boPXnZtp6v6ZezeTSZezU0dV/l+SS93KkeaakyHJKQvE32deaUtMkO8d7T/8i7aYunKeRIOL933bELXmH9" + 
# "wCnqZAGmDDfXTl622ObaCuUDNvYB/hqi7It3wp/YvRD6uo4d+sAk45OW3Pwb9bsGcPkF7AaRHUP3cxe3hiywDTj2MOqwWgrsVJh2" + 
# "uj9lu83RGAvZ84p55xv466Viqjfqbtfyxga8j8pp7PU/kFq51NJq1u3oWkKQnePhgEmX22125nyZ8yxx0Ysy651syTzZjY9X3dVu" + 
# "+8r34M5NlZspmduyi1i49hOlT7N8k84EaCaq3PRuDvkcQDw/fO1bMfZLyXMeYdLXW6kSUpkvxDCGxXMzCRl8ZsCYwVgMBsTW/ysz" + 
# "9TML+f3rr7IkWGHMB2QiBOAFlmHToHKA8KRRmRHkIYiM/fIMhGffU8IEMXhsqSyQ3tGGOALQAru31K8WWz3Qp1nzWKFdUuXmg6un" + 
# "WT/YG1wGFjIJqFJSKeaJ4KlUuOkqdfJERv/WFynZOaciH+VIWWAb7+ZunlbKu8p7fTLj0Kd8eZE/MGGXZK6mG6c9c63J/gOfvv2u" + 
# "8Qnbgq9nZ80X8qpyWV0lbMp35glNUbve4lVz/T4txY/E2zzOefdZfbyLFbt8c3uFMau+njPPfmWsI2Yx/M4l5EHGq0an3UUvh84f" + 
# "Knd3Kjl26bj2+exPpZSMWdciZotdX1MY0N9WvCg6aNmn67aH2jIMcF9XfLGhzncs37ImXist+KmOYu5UfgUrScqXxdgY47RD++5H" + 
# "l88q21OvSva5J3SUrSSVWtq2eN/eviqJZVL7S+LCrp7eqAnNmSlg0j/NMe1OH++T8N03Fl7p6XtAkut71Lyril2P4T3RRi64cH/V" + 
# "K9lON1/is6eBLt3ReawLH9/lLC40+PBK4EDBzaD+djvtgPpJjqbm0qSE7S3XOjvMw68UHt8vMKB5AxZ4Kmo4ReEdQ399iLM57dIb" + 
# "ewG5wqnrHx214B3SPuJpETA39WzPolUF58L4uo4ObmmNsr2SvJfwwUG8Luys+LuiCperr/baDpyyNcA0yGxrX7PdTYckLPAxS8Zk" + 
# "8NK7pV62u0+9Htx3Soe/r2JhEfyupMhw0NvnqeVFX4XcofMNena7fJPzFnVVDTUsXHatuZ9eW0uc3zZgt2JVxKBvS9BiI78Tjlsj" + 
# "076Kn8HWBtV33GSWl2fwaMAZPKrfpYePkMEjAbJEkD2y4H90bP0fzsvnZ3liKDw4LBbskmSwS8bsBeHvn2piwFYYLeEliKM+oQls" + 
# "SbA2MzUnzIQdx24FExy8iMwrmvDxeJGdj3Vgo8mtbYpK+FdOoZYGMqf8NecN7rJTaloU69e4z2Ve4/OucP9SgZ9sk+UX0yL3p5kJ" + 
# "1L33E+/0JZDalOmbOyg3pHLa+4gWb2uDBb/5KPm3kCQ/lJI8JGtiDwqKt7vMmY/3iM0LcFx8v9N8ncfhVcKRHy6cDFUwvHX6TXXW" + 
# "1D3uCZ6EoZXZda9mDucqCsqtzhuU5VcdnERrUJ33yc6q3PPKfTXD0NPkc1oatNkJxdh7by/sCmqT5qmz/9TxuGBSr322244UmayL" + 
# "WgKKWz2EeYNPhezQe+KpnP3t9DK4leGkROxS8lMpnOr/4jpF+3HP+xn8lx91qjWLtn/BmKrXZftKvjktIfFBJ3/X6oByJ/knZ1zp" + 
# "omqzdG8VmyYSWyd342YvWZa/3rXvHfWiKGbXjElPb9srZUy+a3/ejIf9eP2q4Xyx5M6s+N01CQ+8F1QEBl+806JzcIfHVVX+JbvO" + 
# "2ZbL5Xjh/ZMWfN4YZLnIWvjZyeq0tTozWQqvneLhGvzheJnOVOgPHQlRc5f08oP4CMOAEvjM8vP9zuWE2/d39hkX3np4vKmar/8u" + 
# "7yp36HquFs+XM4/01EMUQ/bfam6Rqlz83uwFRuukQ8msI527yyN2Y1TX5mw9emq5YbJ17tKdcv1vSfHt8wIKbf1KVj/s2BF8dsED" + 
# "yaQtPI5vap0DikLNlri1d+cXmz53CspYUPhx/0DLkOG3HbFEirETf1OT7v2SFTP2+1VY6asaDhQelDJpikwUcNP02zXjF/43jwmY" + 
# "gAn4vwT/Dw==")
# 
# $FilePS1=("tZtXr+Nclp7vG+j/8KE9FzMQZiQGUdSFL5gzKeZgGDBzDiIpJsP/3RRV4XzV1eOeCxdwUOdQ1GLa+32ftdZm5/d+/a9//csf+7//" + 
# "Mcz5GGb/81/k1uT++pd/++tf8uSPf/33ph3/ODb9Bzc8+niIm/Hf/vjfn6/YfT7G/862w/jH39i4qto/9Dh89RT6t7/+5f/89S//" + 
# "UrdR/Md//+NfqGXfPOZtQ7TNGC/jf+jxMOx/6qM/xv8h+k368tNY2vd+H/Rf/9fni/8eP//42/6NYez9vImj7/v97d++HT5e8vGP" + 
# "y3Go41cAgm5//ct/+0PnmD/+2x94nObNH0OeNv746uM/gqoNy/fHEscNQuryQutx2RTKmBoS7b6N2QhCxEMCU6mF2DAeT82eTCWC" + 
# "SU1MYkqGyAcGU1X8HSMt3vvpqb3hnkSqPz47tmvwzKcciakYhuNYspFjapsDZ/RheRncLplk7R0DSyns1x+JoGZCdWlhhkksa2kM" + 
# "U83sdQEUsDEoeM6klxJqHJRIwQ18x+ieYJrmVrpfEx3s54/TcYrNHI6lnKo/VmNkcKviLmCH1kIe+SZdYDKels+szJn7fDmuBVNn" + 
# "GiPxm6QO72OTlqoy1MyzakEFEl4yGGBSBDbrGsRXrqNVYY7Lrn0tfMbaIsZaj3uqYTOZHt9lSSwyXHupA4gvJa2dGezYLpA4TQYg" + 
# "MHkMmqoXKjWYavT3eB5JZUcMHD2Ohc2zq5o0zlFyFTZa59VV8T4uR7//9joXtDYJhx3S4BaJNFfZwGaJxOYjBt2+t8OSwW3vH9ko" + 
# "AcVqZ6ugRAn7XAueSYR24RaGxGw8lS0caw0SkCsX0rp3DA9Ev57bKBHD57wWqTRBq4iYqglWXI1sfvBtKVXBe+npuOHb0cu3r807" + 
# "BkfzUwCpqVmo4P5sCO6X+76Psf3ZKgSWotj7cyIViPfzL+LYpHKOesfYn8DrvLgF1gnC+ITBzF9YgFA0YbuFScwtLU1PPadrMLB/" + 
# "Hgs2NBKsu+p8Pp0nqpOOqZAELzDvwTvuoE0NjtUFMSU/YFDdqH3UBl7Pl56ma+LX6aU3lUq0bwrskX6ZlO396TD9O4YbyNuwzSKp" + 
# "nAMJSKqpUCH4GgZOckmoAiQwKKhP272+dOriJ904bPowOx0M8byK1gb7jvHML9QTlZ/IC5s6JAmDMWnP9zZ7XojzK4blZgi8pmum" + 
# "ZYSTp7qAwxqmbeQjZ5dssEic3jEQmOsqh5DPt8HazjeN3PxcLNG1ZDXGv4QABYW0dLkXYp+OcHCvulnrGTlbTsPMoTXIv2PUGrH0" + 
# "0XASFf3JiCSDzzTg3a8jYssFW3hn361Pz9I8BVWXFAgdrNfLnBVki91kbEkvj3cMRQKaJ61wpz6dvaSbllMYDa588Q1kWJj0NsRe" + 
# "I12fILE/XtzMsNvkEx7lt3dHmfHOOeZLwNjJBFgByy8OM0Sw1izzs1ODNIuH7FSDq4rgLEXadBZ2Z3oNGWJ6aokzTZHVGGsWv2Pg" + 
# "MaIabN8sk6GeH738KHiGWjEwT43niLSs1s1yubW81+3TlqiLl7rWEpmiF8oFZWcN3zFerxsJJKUQTd0J10Zs7TgAiSzkElhnTEC6" + 
# "UujpZGZCSqTss7S8GHmZ3AmpTSGG41sevWPQxvnEYQuwErxPXU2vxMiOGR0im9iieC3JXTF3+dj1zd9viMbNaUop3+Z6xM2q+5n7" + 
# "PkYLmEbk0qmaKPamCJMQn4jOOauSoF8k/HLsT6aqjePqilwF/7zZtk6grUrxx9znSF9z8Ji+Fpjyntesiu7qi1L4rqqY687kvOuQ" + 
# "djEwlT3jmDnv54SfN8w49tXNY86RJCbgadrjKUXjakhiGxZ8PscomsR0CXMZnN7PG8PmPSjjwZT01n2Jko7ze8dgZxWVyHZWBAxs" + 
# "SZ2R6uwSsRgirvcirOeXC97HANQmF6SO38XLfijzp9Ydc27Xnl1r1mj/23Oklwvxw+Ezby16i+N+7jiRznyBlV/Od96v0/VZ7fKO" + 
# "EZLtJIL7MSHs744pYReG2KeAzgUQqVI4iZkYBu++oWL6hLBTDun+MV8oHfZNH3iuu34LuuDdUiQN7nTeADqO5DJ7gbPMqAsfgEeO" + 
# "88+UmL9iYzS2wLiBlH46xulYhS6YmCq+nxnnrcLornRi6ikqXmHroqlMAqp5tC76I8eK1DcIMgdnFtpM78E/efTQ5AHX5N7nscpg" + 
# "z3RxCzDyde7yWuzsjKSljgXPLuN7j2aKByLuonTwxR4mmsmlObNVl3cMsBAHOtbrXewHxXmYBGxeOYWgmbrIuksKPyMK5J0EL7TS" + 
# "XtxM8prL5KKIizBN0pNr+47heBDP0q8X+JCmSDrByRQ46fWiVbXg96VpgM051M5TMgNCck09C/FACS263Ay2gcfQw18AOscyRaNj" + 
# "oHd37WdokiCw8/rDt+NceYGV3FXpSVvJa3iXkuKx/fSPd4yPhxy+7fzGt10Jdz++nUmPL54l+TbQ7Z794SAdnsWPN5PUahmevWuY" + 
# "HU0cjQNuvXTuipv7/m/fvbg2ML+97auvfebtdx+WVqn4+PDHgyXw2PbVg42/9+B3jN/58C8ePEhE+92Di189+B3j7cPWvv/bhyOG" + 
# "HkOmenkrTqo6rkubu2sOk/865vd5dIz5Yv6ww76PgLUcnqqkXMsZqe7cmObTcC/kE18YZe5uxm3l9JRWT7fVnwoMwdOTknPFoz7L" + 
# "5/EdA2qI2+yavblfRU2vHASOYIvQI0SNC+8Q4VWqPdVDsYUIsmuI2FvMk/j9WaqWDyNLfmgh1YUoIDR4idn7MHYa0dRa19vKgeW2" + 
# "jZCXkXOa4N4UXtZWzHyPiqYojQjDUMgPKIVV3zHgV6EwnI9nD4cB5chCDTmlbe+Ot0WFTUm1yBKhzCXRbBULt8R8PcET0AyDHcvA" + 
# "Cp8OPq18ZZ1nTTLzK5z04EQP5lV99GmAjHoxUWYGUAQsgXeXWc8650qo17F+VFtFkEOPCj2Yjs8Ne74XOSFMENCFmB/nhX5PQkS7" + 
# "kem6ihyTVHWkSnMvawvxqqznHmUdct2V89t9PJ7LVWNtz6SyRkuGczZ052QunWFtXkARDqZzYl8MSos+iMtZbD5GJUzn08TyIY+y" + 
# "DU/0h8+ZdhbR4Zagyqkj85XJLNc5BST5gJiM0W9GLdRME3h3+SR1VGbXQY5Zj2CfcGupl9t6PBerB64K1nmugP70M2vexxbtfvWz" + 
# "w8seHuSPl/NZpYzz4mfBznjvGOIdEx6aWv3Zz7TEVgBJcp65awqy2RLIADIO43Nrvf3Zyw49/eZnVPrVz9J59wD8/NYQ8qen/epn" + 
# "BIkdz/a7pxEFxn31NAM7YiY4Zc7qhuMteUofrnt7e8rHT+Q1IK7bocnf9EKs5SnQ7z/0w2StPGCq4piP1k/tMOv7FNHcRc6vbx88" + 
# "nm2CuZwwu7ulm+zOxFRI4i+JCn/63IYRWTG2EavNSo5Ouw9exOaHRrwOr3x76A/duH/jcvnQLhPSssDBu6CO9AC8X966JTYY5G5Y" + 
# "8f2+HPfj453Oz+v8+Gb4Q2uuRQBeZlL9mjdSEq5iZJpynzwKF514JUaysFyS3/lNt9yzOY8epE8LyNVc4lkW0zCt6TNRNbYOnJFD" + 
# "iUvecpXdq4gcqSsRzqTkZaxSB6uUrYrFk3MNrL3gPhmStbdutkqaP93vSCEImLPupmsmV94SijCMJ+gdYwaQWubMatfdjqfa/hZH" + 
# "Fu/lGm8RWG1jPhvO9+1xyVwoLU6J3aFSoLQhd/eaG7pM9f3wOYHBO6SnhvtA5c9zN29TCp6FwqHA1TZVrqwH5LQOFaE9ZedRUA3e" + 
# "LC8TB5IaCR6Ydfi+MfRntY9OtULwcd1ekCpqG7jj6UCNLoZqcZI4Xcu2rLiGnVY/QSbM4B8wmTxGYdPxg7VLoVLG1acNrCBB+XWK" + 
# "8mtG9ZRl+dJTt4LksUVIKTtK5tYgRNk1IoMD6LEEa2WVmbIHwxAwRkgakTqFm6gUObqUcIUjc37wjnXLw+3Sp8Q23C0OvJPzUFge" + 
# "3e1JEGdpECTOznqcBxm4dCk+3TplCw0aBavMsvtTsECbqPEXAd46TlkQw53WfQ4HzZg3dac8s7P6wJqMTA9eXwTmzjjnBnikacnk" + 
# "d5bwO69DE21OUS0ZZx0ExAYB4hfOXFZFlpCmJUFnV1x67mqI+fD6k5eSS4uKYk+Xuqip8rw8SLK0ncw+pd4wB36ex9ckOtvgmoZj" + 
# "e0MdQn8ktD3FpqJ7h57qT2FPeXAF9Q22pny46niLvLG9QTX3IgAoZlqUAAib5kK8+YTd+QTH9B98cvj+PeSePI2ZS5N3wWQoQT0G" + 
# "f5fjHnxi/45PPuzwnzOKpF9mYf7OJ9rf8ckx93eP37n2zSj73L/u8zxMD50hcF0m3ZnNQlkqqFnauPVgk/3Hfm/bmWDfdvCHVEiA" + 
# "YphXu/j/ylJ/d57vGohmuTtLSeC3utRuz/+gTuAedQI8f9cJXAp73dkT20eEDRVAKcQvkXsc11LorCFxPh3fz8YWlbaOrPQSDPh2" + 
# "EiQBp1ecdYc0tHuq6TB9MFWEo0xFGxNjTsDvNZRkM6triG8PE+MrJW9PynAlAMca01Vk8wSGCjifg/PkxdftVjuRIIM3FgIDqTlB" + 
# "tWU6R77f8/yTnFW/6EkuELwn9XAUWGgZmwEedec7QY422UMluhtgw/dOYYpnp92DNX+8iBN4MP8Fv5IqiMwmvBHh2lGSjZyKW8Fg" + 
# "k39LU9WK1UXnlNzlITq7refyhIk3CaiBuyRb1/v5uKcEIbzGkeLteMYbSOHHi/wAEtGbLM8jIhCizwEVcQSSXfwBH6cAxyDL6PvX" + 
# "nlZdGM8MjvnS7H5KOMl+bCcjFSkQXAkBc6Qy76imFKbvXqo4lDLUsKATdQKpyrYudLADq2jdmoZ7x8iedIdqo1Lh8hMHxfnCvLzO" + 
# "i9Qmm7dWu71cd6B9fFXuMVyX3MM+NwzdXfuV1NST3Jv6O0bvREA8bI1WeM+SfohLpy1QGiJc0thSnaQNczWzJ1623EPEUgnHMKbY" + 
# "2aR4jxtnw5Kfvi9Rb+ZOf5NHf8mhow93wBSdqmZqCLqqD0cOtJkBtwgiIxSlfqPy7rGon9qfdnl8WEQlsZRhJJw7GId659mz+uaM" + 
# "N8MQn5rjTlCffLzCsXkm0i8cMEsz84mX4rg0UwbG4PtM2XkFk7CQwe348FsSo0iJOmpzETtrlETt9CVgp5ZcGeWXnPsXH5/e8/gd" + 
# "49gGfJujF3nyGOtHHe9XXonnP7NKsOEH80uU+wuvdP+QV37HKp/8RT70wQT386n33AV451naW8NeIRkVEiF9PQaeZdGPYwSgfPBY" + 
# "uHPZn5jM+I0eHzVHCnM2fzidGzCsWnM8YyIb3Q5NPnshfpku+K0rx+xVgPtn1/Pdx/Xq2ahlK4iaHV07477YlTCMkYhqrm48/FPJ" + 
# "eFW+AkfdARAG7g62GjZnUCJeOzggg2bVeewexI5gpMPoX7aTBANBNW5EYm+1qiE4vkbj4wor5XE/8rjiLzfFqVJXgBNXWCnGLy0Q" + 
# "B0kPqqUnpnpxe+Kps3s9PTdLM3WYfN61qL5cteXs3Q6G0Ta2QLQnw0bKiZO582DxydAp94I3+ZoVHpXKXmpKqfRpMPnnM5L7+zo8" + 
# "tnByVfmmXI5redKIJWyp7c4WACbuImZWD3f6Koz8RQ5st34+TidimMYsEnlw8a99BTrjk9nhvwTq/nnklUvOMRtD3N18qwgH43SU" + 
# "81WxMMRREjJqRmD6ir9ovNJ7k3u4YnnS0ChdI1b3egf+9Bvu+dPb/HO8nMmSEXilXtEnyfh1uY/SaawwWZOn/ulCTNO3vbZo7hw+" + 
# "rZ0Hbg7s3l+P4556b6hU01250EftXwF/Cfu5BJ4zQDOqFXQFKsjnRV7qez82o5I8TxbdZSJN052+3+/iox8Yt8RuiOQx8SCn4FoG" + 
# "1G297Md/yHIDRle/bQjMkbYBA8ly8Iw7XtQ1eF70ypB08dDTyMKhbCTXE9O//NkNHq1ZCNdkl7Gnp6pbZLOo8pQk/WG0QH0iIpGb" + 
# "ndTSqCfbRjUP2odHAZXbVVp1BmiCOGcsgp7ha4DuuZiX73pHrc89C0opAssorCPKW5DdIgAJLwQXj3GJHJzMk7/lFeufZYCjjvsn" + 
# "XplnIf3OAPI/VU856paUjHM0t8kFFtPz5d3P2KQi/NRSSNzft70/27dRq7SZV9mofInlvvWoZOuTE7oGVkY754Yz/Tl3jpqvjufI" + 
# "F46uprAeN5+pVs/4J6/FwGbxx7VE//y1fPjm3SP6Vnfh/lHdhSBn7P35u+ZC7JZhZLxzzLngqRnxg7tT1AhTaYhCvI6bYJT1/Gl2" + 
# "b3yqxa8kuQqqnEmvzVrHjTzljr9hhvWQWK87+g3nssylFjhPFcbQvSuDj1t6UdH2QYUalF30ZKRld1mk7BQUkCcHgVvMI5rA5KCz" + 
# "D+N0sFR331r6NV9YRYoUaLBjDDjRaJ2lyEtHcL57zI5ayDrbWQaRRkCq1IKdACCrJ3rQFNUxxkqyvpQPyOdMLBvaCHe9gceAvLaf" + 
# "JWY955BJpgHpgmQ4XxgKxnnQV5owF+Scs4CZ1A5ex7Jbr5+V08tQwwDhrQ236scDgcrrEnryxrQwqRjWaZCAxurJNbQpV0cDXb9U" + 
# "hB6H1cGnRvgoVD+7O8NtCRS8JaLaz/QkRYUaTZIn+tj9BHNcQeFOc+XzxekRUK+5Rno2rEG4OGo5TzVRVzdQTNoQ7J0wL4AVrRIB" + 
# "p9qsYc8LTLOgZRR4RJSZMA7Xx3pjb1AbSEy/yMCLSY8ayuplLUyXTwdDz68Sacrtwd7VleUoEgrvBMPxlzuamTCXgotWZEYQN2nb" + 
# "hI4Zt+cwOZhfcMjYDDEhfAmmq8kRQ1YJajdzsD7NoCrgbUdi1dMb7xVdqbEuuOghCmGMmplQXU/Up7fmqB1Al+F9vXJTCWOeHzIS" + 
# "YTGX+DTPzFCEGEZqys1OffTenwv+inCkcLtBYsQNIrRi7xiyNfFCFMc6oihUziJZ9wRX41Tw54r17xsVPemnNB99YLx91xkLYmf3" + 
# "dmY/3PPRUzyd6RYzHaAYDZJG2pomCkvAXr2cVUudS90ws+qxv4LjLkVzWVYI1FMGdVxgiOO51NsuUY/LgO33XMLgT13pw1zUnrMx" + 
# "M4lJB8tp0lFDwoqdoz4aEPH7fDzmy6xKEtZ+6S9InES1n5oWpu2cRc2y6koH/2DMKqm7tqr7PoQ5czsXHc/lOxullE2Db/7Ctzef" + 
# "/MpeKoAb0g6IeB3jO8Pt54ML33WM1VDqXXeS3nUnH7tlRfWVpYZ/kqV+rf2QqrXr63eOS3/huAIfJMr8ce3Hczk4rvovcdzX4x46" + 
# "9uuxG/W4V9+PLWEM87lPB6fux5Dn39W2/lGvJlUxIjWQMmt4jUuq6qnDd7Pts6s3SfoiUyWsy+8YQ357Tq9TIEfhq2zY1OF8b32G" + 
# "Vp31FvTYJ/ioCuMlqKYzOqIkBQfi5bSTETimAlV15lG7eCGzwl5AvCC4PflhRa4JZFZMEA18sgSgmwN/ASVbfmoyZyCMKl6cGhLt" + 
# "G4VkpFdr6DHWK3fLvB1my2i+hGzmFIEiDrUR6xc91njA5h1qe47gNQp0xfeF22TVJWWVCjt0ABJv8MFBeHjC1udZyUAcK3WDblMY" + 
# "qiJKSFmKxAOCWwMfpFDlWj1kvznhqqOIL1ESXB3KSyM89OOszggULStJJOnTcc1swTunqWNdOdsYLM/R/ICulS1nu3R0suVNmd0u" + 
# "pHh6LGTUddmh6yfpSvatzRgh4L1IH8idWqExYU+MjaayyRRSZW3Q/HvYMBCN453FNqxCqQXMSGWvsEefUCaNoG2omJm8E9zontPP" + 
# "hA3bE/hcGRIXK6GESnP3Y04PSaKrz2EmIr4ZNPrQj0HcHTHGgBBzxm8ESzsLBJAO2mUkEPXyrihzcLv7q/+u4VD+Dx7CwLkn7gk+" + 
# "IFdEOfIGyAjE1bHa340ziWO4X3jIMjfKkHDqwxC4JBz+UlsQR3VVuI/f2KDMb7kfhS+SqNfWumvAdeecLmLLhS2w8Hu/h7a01tPx" + 
# "Y+6bF0u36D0+oKZ7vEsE3ld/o14SMX/v/VSWJdNmpa3RwTW8oeo46Tn8zibepx4E0vvv9xdH0UDEZDv3VJfY+HCVdHAV9yeuUsg9" + 
# "qpH+4Kojn6PDH2z1k6t2nf7wkEDNP2vdHLV0gV1dPFtdxAIbfvKYZPDWz17W95o4R2v7/mb6U5v+XK/6zktH7eL/yUwE10T5VbPj" + 
# "iI2g9qX7eF1p5swuPL5rwDuGnZkPcKdqTdRwlaMhmq87QNFAUUo5E4DTC89VImI5tlBHQS0wGsmJ2kKN79LEPseO/KUOF2YrnnHN" + 
# "lWg8ogOF8Cf5xFRA2HhtGM9oTGD+LIgv2NB6on0SmIG+tIKM165l+P5YQ/Jiz1FP5C2I+k/Oohr4Knu5p3I318XjBUZj8YZW6gXv" + 
# "2VivnyvwcuL7Il9gn7l0AnM/GCY/PQjEopLtNb4QFeJCz0vqy6W/uxjVnWE/zsVs9YVFfGWC4GORWmh+cs4QE4AKlbKAw/cb0yDq" + 
# "KwA0V3+aYPlU6NYcnewANSVlgJt49LvnVT2vzJqrSloMjzOvmcVFwoy724f1URsPxXTosbxObBeSNqEGWGIJn6+8MZ7BAKj7wLUk" + 
# "SV3ze4ilkkvcCyE8QbWNgOfVquBDCxsynBFT5Ae8VMo+fIjm/CxuXatfDPAE8tL2eJwKD8jul7PaeQ1eZtGYL1Juk1aaIZdjztVi" + 
# "vTn5kw+RipmfrfnsnmeAtdj69AhBHDnNxHpmZiIs5mtfb34hBvWTWVMq9YuzIrbHWG8o+4G4V5BNqjiBHHFym4xy4VLPe0nNdpnp" + 
# "tcnnTld3ICHHWlgGLyquyq+vk9yLcXT4/jJQKGpvgvP0iuLu5dc14EXQLmLnpRjBMOM3pyi9gOrTWxzE+0hWc/380hjvisrscD3W" + 
# "KXkPM6GIMOWJ0wR+YSb6zUwa94OZvvOSCdVn+9n2+nA3U4U9ahc1SkRoz5He8Asz/aYX96MP94WXvnHQm5nwrMAeX5kJN3b9VNmz" + 
# "hEvfuOk3vLRr4sHrBzOpgnT05FzqXcfa80r1Ew+ldANnJcpOVQTfj3P/hW+sT29t17Rw/z0iPsz0VffMSsbV99oQpqp35sj2/6eg" + 
# "/KJ3+vUYY2/W2ZntT6wjGFizM9svtaTqT7WkkLgCu14f65QilgdCSP3P1ozsOoQpU23hNzujXoqdLZGqZScdUlb70CAEuvkrHmu3" + 
# "qFhUVM8zoxETcMBwusUvJK0hfGLrl6FJEJtkwHQkmKSarSl0HY/nK/qoW641QLb5CX4k5AMdLuGzIusoWRlllkaG2Xg45+rdLCAO" + 
# "9+M7kF4v6tpbQW+2xqU2GfXICQMtpK+3tuoSNlMpfdyuOZLxkyXS1vkVqyCgS/f7xsA2OOIAtTDiHc0jByWywZgD8rx9cvUFa7s2" + 
# "hiqE7zd+fCwFat37NsQa8QESqHqdHcvywmCGF3gbHXFgtqfH5Vp2zQEAMA5NvrEWgI2D6iOTsyIQNBFYgCmcL4Qi1p458zYQe6Zu" + 
# "lgjokBfLbFjy5E6WPHFMvBXS0ScktC7cZf+skHk3Cqd4IoU9lxeQYW3y2sV9mYXv053LQPgUu448chAarOO15KbshPr2UV9HbSPT" + 
# "ugmtTF7wHw10O7ms6ydtcNfSm7gave52q9fi9azZOgXbSP4o8NvMF3zHgnfoyNVRr+wEIerKXL/b8pCc49gcJ60fOSrXeVZG73cR" + 
# "eMAVsgnWEPXmC6AdwDi/Ar0flt491uSRJyiBfCFF1iUKXmk7XhB3ZhwnX6+myXiT8oIqp1qwU0IAUKRelUoEUy64VjWNcDl69BoJ" + 
# "VXHJ2ZFOa3TfjawN1YEtQu0xhKG5Z4F3Oh9m6qlo04am0HAqNEinidTJZHjebnJ65HONknZEZLbwi1yryrw/3utpB3P3W3Ns3z13" + 
# "lSMolYDyhdYM7/mCwYBgoxzysj0N/o1nE/POT/9FljjG6S888Q9ZgnrXq3eW+F4z/qx3OfIX61v95dP/MnfGwcA/9b8K97PtR++L" + 
# "wJ8k5Ui4ebDWwTCapCgGlspFCnEkBcorBktGuFAbpuG7A+Lpnru5HPTAOHynKEK1zIU1PuvlcAw9xjpN46vv7HdoP08D4hvXvnZx" + 
# "/WG0X7gSt77WprD58WbKbzWlKXK0lqOjLGCs7ev9I7Hj/gFhacIcjZu2jksWpX5Z2ysdGvRZV2StmrE/TVrz9nttau91Vzn3a08f" + 
# "/9bTf2Dvz9OW+NHfFzErNC7cHWnbzXlu93YwKQBsl8hgtWF0wd7Pe7Cz6SjuLgFZ0eOs1hDMx77Apcv96Huwwu7AnusZYrGyFxpr" + 
# "hqtdi7YDp13EsG3pemjMpr0F6PCA7M+7lpHyQveBil6sZxkd4/SB01kJZL1ajOcuQsbFeBkx0dyTKEO0UUjw7pJvmP5k7y99vSQx" + 
# "EzK+oCgdtNitFnvKoeu27aIvY6Kc9HEVeg56cq/HVMfsy2IvrumjgY7pwWhz7nltMX3asRriLM+SkpQKu+uhQeFJuYyLBaEJ9bjd" + 
# "kWDP6EhGsc5T6cJM+mCiC5UioY0pLDbQhavsX4xswbq12evOANyR31qyoO6GdG0oHe92/0JpDe+lNKdrGYZewaZaVxrZv8TdO2/1" + 
# "ODnIXnYHcxjv5fpDBg6fg7V41BJMfq+nGM3N6+PcJrBqU6kE4mARWTGeUKb4Hr+Ycn2tvNv50DxcFunFKIYCNZ/+HAG3iMOdqFRH" + 
# "M2fOoSnPulda7qkgaJZzCoMR+iq5/eJgdJFc2QlPJwpmche8bPxy9OavWUKi/NJYJ3aKVwC4tig8wUhxHu5wvwWCdLMvz+pqadnW" + 
# "cV1MUzfPYmleIG86cLsCx7M1VzMD75MhEQvHEr2kT1c3WCCNq7qykLXJekim8ADOE5W40cW63SJ12r/9EvLmoZn5MV+UErmkuhjr" + 
# "DtqeXBtNZHHb8BUl1TRjesmZVsp/1ardrufgZ5+Qgd99wpH8XZ9wn1QdjwvrfgZDQbWDuyupOOhCeabJP/cJPWMDB94/9MMpVX3m" + 
# "52Rx5fpm7j6pSb/pE8aYhM1f+4SEhH16g8f4+Af9QV391h989/xIDNix8KNHAbfsOr1j4q4oBvatZ/Fj/dPOkt/W+LDSu+ay/bKG" + 
# "iTRpacZnl/6s692P8/M8EpxSZ7XYs1YSSR+ci/y6Juo/Ww916Pqu2ce7Atb3NQARqZqW/e7/799ZAxK/fTnX/fZok8RcZu3btR/X" + 
# "ctSNhD/3Nxv1t/3N3/U2P/WxT39TvdC0Vf3Xa1MHn36rgX1blxlRqlpIBIOzEF693wkR62sVgvv1sh/d9Ywsi2yt+8azn9qWY/6q" + 
# "veJHexkcI/v25e1odNUdZdjCYJO4tGANPO6qHtvTyww7enxT1MrBEEaFOdDN1cjAqZQsZ1LPxeZXcDmbcE34L6+KO4HiM0YPZFPf" + 
# "n+Uk+XQZcvWx3uG5EFOkUpu39LM1nDq27IhKTmEBvj/MR16T+QKoSuCc7q4W3PecRkT5c/qU7qIUabl25B7AElrg6YGm4YvHVm3r" + 
# "V6kUlFU32KLvcr6Wl9vZarxruzhjpr8wZrvOesVu5UjdOAY+YhQajt8ppXpuBKtEHeahhIX5GOUUs0N7JbK1YTQU7d2ssIJ0HB6w" + 
# "xeqhtMKZxwFbbg9eT6eyomtSHZEJxHndioJU6pKbV0Cba9XtzeynxLuZWbyP46olCdR5lkrf9XLmMEwnHgzzwmKIql9dteYlb7aE" + 
# "OWlNEUDtnq6eOwiGFHoyfGFeLHI+jxbnrfcZ6Vro5sQRFJ+eR51f8T2A8jirOukCkAfBGQt8IKLii/OkW7h2I8wIpw6qdyODZ4Ar" + 
# "o+Wm6UNmnyqeXqaz8ulFl8Tp2nfYPGZnmT9TuEAjKYyL++PMDIbAC3VnM3fGUmrPyubZ2v68vvjoAf+D93x+WV/8pxrT1/XFH6/8" + 
# "/Xs+R9+Osuyjd5dyGibGImXRcv28Fd7ARaAY1TTEzR8+/fJOl4DDEp7++Z0xdV7eazFbTMAwgSLSXQOZL3Pjs2aiJCV1/uV76sxi" + 
# "rvCtLk/Ie+5KbJTy1tQ/v5Nmft6RmL/Ot5KStHdPoeouM66vRAo/l/2x1NDgYVUh30+nX3O+z3mYGL7n0BgFC7Pizmopni2rdzbn" + 
# "rt3diLgP1VOKnyueTqLj7X6h2S9A8eEzqSfo9bP+Q93HM3bLYnStvQFX0D4q57pMp1O5qXUB3ljqEa0ad4fT5XpZ1Vg8n04mVV34" + 
# "dKAebnL0kc3USl4jx1+FymGM+yQCPF9ihuJNr/5xH0/yXRFLMCXPrSfN5YNimODOvyLBga+vpMEOLcR6W76qGltm7vPJCtSzFx00" + 
# "sVsKGKtSjEaQYZwpit00oi/Ps3ku0fvsjAYfp+zKsOsx5xD6PVGMKQsy95YGLUHdsZ53Cbort/k1C1cSeZmGCbjxOJUcno14EtgS" + 
# "rk2qFBg9ftS1KWbZHCOADV3Ebp2HCtgoCD56uQkmttQs8yR5Lk0rloQKNLwWI9z3wO0Cc/1CKBclO/oN+vzKvdAMHqHl0Z7OuMgQ" + 
# "gaWMJpAQ5vY1F/ACUtIESTEkRhhRiAcyuEy3J/1gJSv79OfQJd3YOpOJixP0FLFn7swFGoFX+ECSXf/vPsa3OJKjFsm7rnyh3F5a" + 
# "pzPE8vlQzzV/sHarYHchQqc+66kHFCDIaRY5YtfsvpTMW0ifYR++uuiU9VAMdDF1RpCCurUuoPr4m2SP+nrEROMWJoKF15tqoGhf" + 
# "YmnNG3hOuFNEGgCq1GWhKPb7fkrddNbQ+yK6EikWVjxF5lEPOocxuDTqlNrki4Hrse9qUCCpNBYlkXidfTK+QIiixCfl1l1jOptM" + 
# "r3U5ktvzPmxBf83neLxg9u3v+qskfTTn9+80fNWbn7nHf+2dhq/vMxwa9PfvNLxz0VIwxhc7Qk63qVyGAMj7HdNjztoEo2N0he08" + 
# "haXmwZYtW77fxfw6/3c9Gb7ObxYz3rX5n2siCNVcyOWTQx618QKD9p9N3qTNLrDzn/dVl10l5zkkbj7ZjznPqtTZ11fAk0suijLN" + 
# "ODgIy582Xp7kaYLhmp0mPZnLhBGhqZCTU+2EmIrPv1szcGgOvs2f3qvj3k4gkCC1iGyIIqZV6SEytp0cFyNKx9xesCORMGinWQrp" + 
# "ojpChobBRiWunnvNjzlXZeeFEtiysJwrDZjAeC0zK8M3RIf1VTQmn4eABkhlHKGizPFud5ff1Kk+V1WPziV+aKEouaAWXkZi1MMn" + 
# "Xg+l3jQazkshWyyY/RiYsxxDSU5CSoKdR+SMojKclOE9zjQA3qTDX4bzjBWOIkZWr3XgdhXosGAAj4AW8Y7wdGatzMK9CFe/SYF/" + 
# "wQEDcW/MGI6t2vuQ0R3vRvIIR5gYBBtbcxOeENtU8jZfyjMZJ+F5ENgzM4cK1k+OwHPYEiQp+bgmKuyN6PTiSffQMWBDeuQ14FSV" + 
# "zMECYhzTdI822+O2Of2a4QlNTRxQcPCVLxtwQ9EAYKBX11Br/GQH6lijeIq7KQgoaJhIkAROJrttvDKRQvjYio7RyetjRUbZ5XEK" + 
# "srxZ0aHRHeOsaahH6ntzf8SgZ/967chyuvV157S4Az3bCVx7hsfwpa7ppjnZpirw8+UFxIRoJQNZA2X8dE1ObonwWH9ajSzg255y" + 
# "hVRJqlYZfWRU3e9jaJN3AU3mjbpbLPLwXndASm6jcet9uoqh9VoaOY3dDj7F9htdJ0pIEHx119fJOZ14+AZOUJjAI9NuiBc5nCo+" + 
# "wCwSAUMbFKXhcChixc3TVW481m6wdgq+iFsoVZAU93cl62hPdC6n0TJQFxKbxKV55/pZf/N5bZ1qor9/af3/Ag==")
# 
# $FileVBS=("rbxXj+NKlu/73kB/h415mRkId0TRiBJw5wD0TvSebzQSvRMpuk9/qMyq3Yra1XMa954CCpkpcSkMI/7rt1Ysis7rP8JnOvz9b+Z9" + 
# "/Prtj//+wzXjZ96N/0U801d9b8b93b//TXh8vf1fVPtqxv0i6A8ruzd//9sf+7+fBuaYqK/xv9xnPt5veXP/49/4e1W1f5j3+PVk" + 
# "Lv/2978x1XDfP+lGhcP9P96f9x/Qf/7nH//v//rj3/6fpn3l//b/7UOb5A/h8e7kTxv9lY//cUIQ/D///rd///c/TIH7Y/9B3tO8" + 
# "+WPI0yYcX8/7H1HVxuXnBbIgDBLhi1IbCNkUK4QeU+3+GmdR1I20KUJnFmojRDK1n592dCpTXGoTMhdzVD5whK6TaRHv15upa5Ge" + 
# "TAt/vv5p93WNgc4iIZD7e7o1ER3blc1owxoWbhm9PJ79vL+3v/9p9/77z/80kclEyZHmoBKzEJI6wbBEIRHO3IdHDf20Q7YTzwqY" + 
# "VhFEAFW9vo+t8mmKIt3LnKaG1xLy3meBYpji8mlX4kbqBKai9A8xbxu3Iv2Z1j/niZH3duf7xtyA+dz7RZxshsxkyoCEhduIgEwV" + 
# "hyRSmSmTNXBZKPCE1HLZ16edD2dVjBhVXDC6TKDfnzHPvA2zQ1Bf14BmQplMv17/tKPS2dDh6xjBxiQwCikwSxe5FRS4+iJYxOO7" + 
# "bVnmGBaYT90k6cATodANOh/e+2SS1v43HLpKFW/EnZ2hVbaIk1zYMzA+mphlmgzf76s0s8rb+7+NKVYVyqz/Y6282/Qt4P6VCSUb" + 
# "6cymPu3ousTMVytwlb39ZPrs880igHX2o/+WyCqVjxhdAF9Sm3fyiKuKfbxTwNmpDVdNVFfAfAYraUbwFRJYAVIKiiJy4df7R+73" + 
# "j05TQQP6ua8NIm2p/XWSEJCmIoWc3O/kbbq4wiyZ+TN8Ka07GFe9ANaLORwQHsnlkDSi88qUd2W/1surEdczWC5z/3nEF8lSERj/" + 
# "tBvb/jrpzlHExmeQqBXN1cvElFg9sWPUP8tWkBu4axXpRHefdubptb04He54TNLCaulhbotx+ULN2wRviodFKKQcVI87IddPO34R" + 
# "rmmqwNg0HINRsmW3OUeRDD1l9nxXVtPWxHI5tyMpTfSnXfh6prfzvUE43Dtrx1AIR2LCmxcd4BwcnAP8Et35cyknT7n5tBMk3n1N" + 
# "MIHNvIkfXpQUOHPxOOBsfDxA+gVuc0yTOxIy6pH/tFMMBSEtRfPXM3q7c8cgjJlwKfz48ZQpTRzzoNSHEIm0fAP0rM/yeUljMnEf" + 
# "9+heFf6Cwg+4Fqe+Y7UaCz30kLmXVyILPrCuz4S66bKv0FuhBOfMyrUelTnvHF0eDR9xdMKVh6dstCrO18A629RwTIs0JRxBV3E4" + 
# "rQ2u15xtIELnUi9Vg18dd1ljZ3kC47szwSWWeptDBe8pPLpxKNXUWIhT5nvSY4kbMn2eS++E44gDtAddWi/1XiWznLFLBEHadt4s" + 
# "dDUyOVXaljk/7z0JhTEdyGdAJ9xwl565a/FS7goC1RSSUwrn0tyer/nqYVQTnR+pHelybwL34d4495E7PWbq1QdUv3gXsiGphZ02" + 
# "OcqKOIJvh66imhf/AnS3MezjMSfkJE5zN1MdLiCIs/F05jZaUBQfvKNV7ZK46zkH7KM0ZczdJ5F08a1dvCkzHE24KWmmjN4WWhct" + 
# "5GHLn2szAXa9c4RoqhxpIvmy01GGTXVbfr3MerqcqjKdJIakdu8DA/vWmb3svmv7W5cMSCN0/rg7JppIOU4mLm+9TZiZIY+zzoI6" + 
# "v/f9cZmZ+cuuIol5plJfkGZ/1xWb31Vy5r7fSwE9I/WZKQiOTI19bAQh7w2R9Z2kCYYhLJL+6rtxYTSaOIO6m6dKT0BZIbYJb8xq" + 
# "fpl8RBxutTJF7rWMYCX7+t28gjpvs6DOO7u+N+/fnW2/fo1oAiLT9EmmDDA+Uo/f/rmVKX/31f8Yl0xw+78MSnjifFuvex8UYB/9" + 
# "pT8WoZBp2Wdlzl1naP/MmSUI9c0VxKcd8zxkODpCdZcxL67ixnAoqXQt8/qOqi13NPzuaqf3tjCuKqAvvo218I5JJsVNC4U+mxK3" + 
# "LzB0uGbMlEaBxynNiSHcDDK5T7s4f7py5p2YVqMOdzZhbLK5lkITD3aBpgLKlXOKjgN5vZwAO2sN8wcXEbYVwrku2stx8Q/wTODT" + 
# "2e/ys9PqiyUZ1wkma0AnLAxHnkTTe/6Ny88HosNh0mQlRk7aFSe9sivna0RX24l4AfdBNek0M7oWDRNBlRpDyR1k9qGAHVzB4oLr" + 
# "DdbUWs065DwD/NKzcLIaS/Qci+2GWNqLx+ETqiZMEOR1j7HMtTsizANHLgqw35uDzzn3Oik04exX3AWndE1KDD8VrNLwxhB+s1Om" + 
# "7+ykAe39yVF8WzzHzgoDXyvj9OBpFo9uF8D3Av72B0c5O0f9hZ32ff/t/1uLPikVwEs/WMDiqjH0jGrno5dMzV/2xCJXNuwUCbdz" + 
# "wUrqn3aJKw6hK6fObvdmnoRjx5irXiAvfPMPsP8sYpMLYf7gn22/bn/tk3/sL/75K7/41r/CP4DOv1mIJvqf/COcfsM/rLHb2YC+" + 
# "2IiRRR7ZRXWc6hCT2oUMv/W0LX7dh+B+/9qT/oV4X5un0v47Q2xB4esQ94xa4Ylr/vbIfQgTavnTDjpccqYlbe11qZ/orKa+VrS5" + 
# "sGHT9sATbH5dOFY6ia6CZfGnXa5cn0mvZlGy3GLTmRvVEmubexCyXqN3T60GJNfnR9gxrPtp91IHvyYlT1PMbg4Itr1xFbaemJDj" + 
# "YuxGrvJl3p2SyWLwMfi0Q2E/FI1B83wMxRhEJzQFrhc6g9Rbu2U5l/rWaRkLz3kwG7DOSKd+6KGA6TcEiy2LKAaR6C6YcZCIQX28" + 
# "btcAv7FNkcQvgCPLwC2GQWYsVnjtYHR9LhGr2vQZ5Q5Pu8UXVkgM4kUrk0sOn3YTlHO0xoUG3ASVD6Pjhj0E0y9Pg+ajaf68XkOP" + 
# "4Jq2hSYPiHPU8j6j8pCvZIMFjU3L0mbH+rNzwokL46dQ1rT/OkaxahufdqfaIYUA8nANjaQHchFZXO7w0UduLHvM8GwiTXhMLd+r" + 
# "aIBbrUaQteeyetSDxFa9R1i29QxPRo701OvokLWOyx7red6uC6ATRvmCsLzLOhh+WI9CMgSnq9GUtWBUlIaO6eRLzYbXu5VKn3au" + 
# "S00/eSFN2fi9Tl36V0aw4AR+Jp922hEimePFbd11jwGOOlVAtmiBjOCditGiWcDftjVLFY5EvJ5KVi11LnfD7xmBFAD/8MELgkz4" + 
# "b0bYdZH4LSeA/vbNDOnM6N/MsGveTNEfnMB8aVvCzwbIIYw86yFxbGmYU+E//XIR1/Mr/lMDsSKCIYCX/tTHE3ny66XzT28tcf6h" + 
# "hydxihDDVPZVA+quOMj8zFHUO7a3WXIfK7n3PCpI/idH7OwwE60PrJeQN6CYbqcbrKwJhW0/te8Hs/yphW9t+7R769yXVjsK5Lun" + 
# "OXSxxq6vU/LW6RybFViehfn38/lmFRYGWeXW/KmjL3+Pm2UCAu4fZfacKUQIvceHNGETBCq87595Qob0qaMnl1jv6X4fXe0E6ODN" + 
# "TaDnJcnFnIcdx+iWnuWyJohC9iDouEhYXHy3XNU8lCkQH8nExvnG1tWXQoiLytQv4hj3ay1l6XIazjEbkOZjetzbNQd0nr3kFFfx" + 
# "B9MxW4Tnn9eLcu8KkxUtG5NMQ5IOSOOYrl+aDuD/UrFKuQyRtXi7Cq6CCsfm1D9obut5SnODw1GOsMlZszS89592y02LSKGfzrGM" + 
# "o8q0tqdFGaqKoUTxqU7DU9TLsHA2dBFnQHcvUUUkHvaqt5l9lLh0hCTk0RVp7nW9onZeKB727roQnzCA/2NNmsIPgSSKprjgl7o5" + 
# "PGdmtQ4EsuHmAKUWRnXWM64zexY+7eZrEU2N//INaWEdt5DKykW2C3LvaGdrXXEcF7Z7FclTqQEdnLOTHzgCCacvgij2SINFYX53" + 
# "k7hLUruAOzK9Oqc72shXCYhziAHXHFOZ9MtNOLlGaL04k7WT63phL8UMw2RAnWuxJVEoAfaDWQWC/wjzKqnSLo3S8XU26eFewrdL" + 
# "39Ychvsd1lt9+4BogK9FVEf5wcwmozpiVwsVRLKdjLnu3fDBQ7GgMR4eM+NoYofx0857psYoF4WldmfiWkH0eYmlYFyaW59b/FXS" + 
# "qPW8BEwO2TTgp2VrnjG2Qp2p5SKZg9u2eXnI4zQOLX8L1SM7lwWyOE+kooE4vL7bfT7dI92auHLBMu4lhvtSPCxnaBGP+84zyOfF" + 
# "qq+eiAH5CaJ48+W886XO/MmUtOZRUm7orBygvYtDW409XRSYl9/l5pzi90z5Vz775svfMOUov3XumynL3+rnzpc/mVKHr+WbKXcd" + 
# "e711SmDfGqqDfFbosEyiHm0Ji0zLq1wQ30y5u0/a2lnt/ZolbIpVnoA4wGn/JUZ+jwHgyH+Rkd9jAPT6d+P5yi867s7I21dOLfzO" + 
# "qX3a/TW/xmlfOTX/nVPjSOI2GcfsjOjVCOyja0A1z3ylLz6UQRvFZd70gC5IwJavIYtdnIiPeUGlRpwaQPx+E3i2X8SzzjxZRs1J" + 
# "li4jD7rw1/e88peTePeIeI+qqMBqgfhIK56qPjqnyJfzBW0OCnoQBu6Iw94rPmAVYhbJa7le6008Avk6rHLYc7+aYXphuPY8r9xa" + 
# "hxl92l5UT1bZaGG9W8HoJKJA/hMi+vvVeWmhlbXn3n64l7bA02mcFOKuQ8prYFV5buTeoMG88NQe0CW9wS9UYFivlO2cbmsqWfz7" + 
# "ZcK0lDpsSjA+LNq5Px7AfKY7LD4jg3KagQiuWx4ltHX1Vjg6ua7eJOPygJcdLF5tAvi/JxFF8KwrJ/t8xttZVMja4Q7Bzi96haAH" + 
# "9ITqW7EPmVZHYD5fnaM9GKs9cbUieg0tPJhTcsy0MROdKiHdM5lSpzuGrUKYAevswURWp1thmuQXhXzWoevZIhrLZ+aO19yNdNO4" + 
# "mLyX2FFAPvI0YUsW3sNLCtlaEZ6Y/oQk3lPGIB8OO9JaL6EdJyiv5jwG2BVig4rLyxHCNJAoep0FevfvZIsKpL/t69S5zPw3qwF5" + 
# "KZLcY7eW+G0+6WcOif9mNxW08xlWYNayZJ6SfOJW2cyXvMWY1yL01sX+ketP6J2jPu12fmSIWSCzgjC/c0Jf+SbmzYRv/iRShpBJ" + 
# "+csW8A+6LstE+8Fnu6KQ7dd1AqFbMsnMZOozv+alCJrY+c1pUn0miY28/cxDGTRJyQyVaj1xyYruK/cE6NLPPNQvXHX7U0+vP/RR" + 
# "Ae5fBBvVz7z9J2t+8+UA8CUwn9xljiyS+4U1z7/jS1DPfs+ab7780jlH2fuK7XFzYoL9vEJvzb41BOJvRAG06/veP9q9AuslRohf" + 
# "+ft350fv8wfwnIu9wE9twq6NGLK3x0wtyB3WYI9Iblfifg5uftRen49ZfRwBP5baXdhBokTlkNPcQ/sYO535vHnmkXGZcoOnjqwD" + 
# "fxgTxQTOVygt6RldFhJkPYR3boaxS5nrmotUa4nebu4oHwtVcbEongFuPQ1YydxTPW4i63Cnu5vQdGaibhXmc9SLh6khI+uOTdIk" + 
# "BfQ6wQopZTiv13JDg9VHP5xsh3kR58n2glG14wd8P9rxgh7K8NMuyxBrymlTw1nTwyVr8leHCrK1wGzyKmZ0Zz9xlgr7xgoBvY6f" + 
# "9AW5wQx930ZFyu6VOaBsLbNJ0sCyiTrhQbKH/GkmtAv421rsi+OUPm+475lrMrivEEsqPMxG+BkoQX9uZT8nhyWdXIA/B0yvZoqZ" + 
# "KK6kUGjFLao1ZPVF3vUo0wO7P1E0TGFa+eB9IH5oDKgOTweGePh9HcMTMjxmjMxzqxsmKV3qrhNP4hMPdNoG/Ep0PtfK0p3PEhTb" + 
# "rsxLlc9F6unAaVGBc+/AAhKU9jXRWA34lcQdPOkiKuGgGEbJumf/SBWPixUHU4gHuNWcp8oIfXMxDOA+2CXntbNPULJX82rbpMWM" + 
# "w4eAW9TLSOx926zg2tzdXpxTIE7dZJxQUuzG2Ufdx7pxutidvTE5jDh6gkb6Zcp6vB44bjsDdsL68lYeO9c2IyNOdqT7gmYK6KwE" + 
# "U9qYq8yirG1I2ZkPckAHq+YauFJgB4+roacTahwm7aC6R1kQOP/NmHKfvvWVSAUgDiAkvVNh9I4k90Yhcv7pdeq46r89+/20c6x/" + 
# "jc3ePAbkUf7BZoNMtT/ZrPgdXwLt/TV/Sesmacrb7oeyWHmf28qbgLzZEjxHIGb3/f5+3f7+3pJ8UveY0S3IVdaHmdK/8pMcM4vA" + 
# "eZVeMJ5M2l/92ydPdWBnSygyiBDxGcNZF9f2n+MF9Pqfs/UsU+jP8Tbv8QLr85ex/2a8X1z6PksH+for30kJv8l3fuU4068cJ0Wl" + 
# "EgXc992fQqjpXLlzaSPFqhnk7U4KvKasduoojR+uj4FTV5/xAP1skINZ0r51G07xM56PbQUPM3OyNhIOjSMmCoWkPHBMJ7MQ0EE6" + 
# "KQ6owmgSvfBMgiZMgxuWK8eW8KjRK2y5MCxcbg/+QODAeX+2QcchfMRnMhoUcit4a8TZJlUe2UNsffVZvlIztC4sJGw2YHd27Lnl" + 
# "E5/u8n1vJBnUQDWGYglGYKNIX+GcJYRI4nWXiwD/oCt+V/UdwYYDTzY4rvYugmtXMlMJM6mLDhHyws/ZJCYAf+vqwv0MTdv0LCGe" + 
# "O+ROPDtBsR1GTI09zoqXXiW28vR40gqQLziF86VhM46ZOKgcRb1sGjFgEBqFuPbh4OrF3dKQaIK6tQF/hGpUN/HIeaJRLyRYmCpy" + 
# "bRDd3D8W8HIbxFe/IOL4EtCwBNY1JNfcVpH2Wu0RR6I4XlwQL4GJGV0aVdK4VjY6e3onmM8I4Drr8loO1zO3kf3FSqKsZePaD1Uy" + 
# "kKpZ0/BO7TB5W462nK2gf78imp7lVKI9BEelBGWwfdSGkQ6VRIQ98b2G8GezmpGKB87HqOaWVxxjeUaKeUe2u3CXvuIw/yCj14Dh" + 
# "7A6OmrtxC9qVB/zDujb8xApmd39kJOVAUmIEvBa/zBumEpzbkAVRGSM/DTIJrGsBIQgCsl6nlpu08Iiu93tOrK/DdUXMG3W9pLQT" + 
# "rWbjNeUL2LdFJmSHNgzHoTy26wMz4Cle+DALiz2WnxmCCN/nDOge33NAflcmv89ahVn3ZXK/g+zVx+15ufdiprcnM731mx/EQVtI" + 
# "EWgHffNzqrskaQq+v2ZSkZSpmaVtMCz7PrjeiJtqbQTI5V/538sXU5OETJEDMdPEF79b3/ldYSZ+o2e8aX/Z0DQhfbAgTdGk9J2L" + 
# "Jhh9I0mZtoG4iqa+a6GGYm8uZfbriUqm5A/OFUg2S/7C1/G2syXyC1tDim5vhECmwRevv/tqpj7A1/s4HuQ7N2x95YZTFfWxT0aO" + 
# "PnKwQDz9Txj51xysDrEAJ+/+5Ae7t2BumEPniCbZT24G9kML9ut/yg0DOv8/9OtHX6Cf8wu09+7XRpDZj7l+xy8RrGzxr+1ahAKu" + 
# "l9+cYfv7em6ZQycEq23yWBCWL82RgHWN3t1oYwbLEFWmiITX+YlP9eZ5t05cUHbl6rhv2KANT8kGnJPsbtWmngmHRcfj7UEsKrde" + 
# "tewqjk+fysTQ4Z+vgc6uSurPQL6co9VsXUV4M1bkUCZ9No92daMSpWCLsLRM5pCV1JXFxvUE8OCitjoclA8Bc2XU9Qgk4GOFJ1EH" + 
# "hbccF0ukHJmmNBMnd4B+yudn8vJcqKjr/IWfgo5kAzrDpR2fhoOme1oq99PWJqkuAn6sXEJBVTDPoFpy2ZFkzuUaHjONfgXW5nbH" + 
# "1Gb3dvONqhkgj4l2DCI9IFkdkThO5waVKpgVYj10MKwpi+mUqnTMx/T1EAD7tvB3aZQsx41Qp5f19VhcdCQM/WQPb/Tzmc1KRHGj" + 
# "FB79CgP1TKdewsBgmJOiCkTbEeNOnriMi763aWDLljHCgSxEaQPyGoilQ/BZXPjsCT9eIlQ75wtRvdjntR+ydDYxs1Mwlh1DkwH8" + 
# "GDH3wYQI5qHe1R16SriL9F60Tw+a1d1a2Y81Hf0bk9z0F5CPVBjvVOSq9Obb9M233J98qyuDNE/eHKmvezFcIYBD1kt1Cunf1GjQ" + 
# "FJnTINMC+uLIC7MRxo/aRosqsSpZSSnwxC3wyoWlv/MWJBED/oiCuipulOpukvTOgZhsoDNP/DgTXxw75HbcchTWrgwTbE+xBWZv" + 
# "g0+muB6WW0EMf9YGOo5lOKIdN19MCtjZEJPqsLPuPFmHrpLtP6coJ8nEM9qdXbuEL3/wMgNy8ias32f9P3k5nWWLQT942fvJy0A/" + 
# "f7Dzzsu7H/O/eTmTtQ+el0P31CWcA9bhmuh8+54Hmlmdf9QGsD/O51bS3u0qgQXzGj9172eu+Su//E/4F1hnv7Dwm39zEfFfttM0" + 
# "BpKcb2WdBp3t7I4ZOLfQdz1jW4e+7hEZY0K6TZHJYgZ9YpVJvgkUq9wFhTJF8wDUazinvGtcLM9KfaWg2Li903y7LvRdIxsDem66" + 
# "XNT45+NGqoCePYpH1iXvwlSeHzR+x4aByvEXA4VzL6Upc7yV/owMfUjmQJx6xrMjEs5tr0xcn7OGeFAt169tSoU5whvuGp8fjqKt" + 
# "EOGCALrU9cMYVcgUW4nKZaNkZlMgTMX8qgz+gj+jV6msPOd62Aj4B+noEqT0OHBNm6NxnQ8m3pp5nfK2ALnNEb1XSoJCJJuYAZBn" + 
# "YObulSTBwX3iB/rRQlXMP6r6yNL0UxWRp9uHL1u7ZENb0kC+VcDp42o7wpUmmKMrIWKFUOhNmoWuOdXKJq/daMx7iP9sO2C9nGtc" + 
# "sRU+qSyakdvJIwSaIyZ/bbQRq157WF4FdwGbEVmtgP2+RkRAdxJCrydZag/nkBmZ6zTmlrxtxxZO/EeiQZIbzIEA1CVE/mAJVXry" + 
# "hftIdTk2nNA+99TOGKSelfpwuhonA5sKREnvQN57IIZpGYhGuKghNsDtCmP9Pg2kwLXHLT9z3cIWh1pNMgTQa6+5nlYcFlGDU0Wm" + 
# "7TdGiHYJhSI4117ujbieTrGxpD5mij6Qv46mIlyRxpQjUtPYYa3OtY8eXf8V16t5rVqkwosSxmXiDtw/FOPcRUJVpEZ2umGEcsJL" + 
# "o74/aANX77B14pd9CJQ+Pa8DGG/+ZGHDn79qHv/Cvwo2nfpegp5AXYkj0BksTkTzkFYCjm4g/37XP/ysefi0+6X+Qf2Vfwnfn+nv" + 
# "vDdYt/3FwvZMvGsaNsL6Zlz7N/xLAHmUnyxMFcS7DoIj2Xf+mZjtb8be2bScjY1kW0YF4nfd94+/cOopfus3L55iRP+RW/7We4CT" + 
# "39rPipZuv+sbd1auq8L3jC6CsU+t/2JUMB9ig7xKlbO4EdUved7g3SegvR8533eeN/G+2lz3n9Dvah7B+fzBjrve0k+s0u+n1rgV" + 
# "VRt7NuM/ynEbqkIdD/CQAvuovCP+xdaYtrWxFbk+CcIIiYRY7HvuncrxJiKHKl3G9qZnAE9gMRshHAubZmB4l27Uz8L0opF5O94U" + 
# "Xup0rPEuWTHQNyMD5mW9C7k41MN1JdxmSnw1YeT+5J5PEnMVK7IkYcgj7/ezGHoAD6I2yTzjg/9qzehkLs4Db0pltAvtES8vdnzq" + 
# "iSEb+fEhNA6QpyXaiLlw8/Gy+0ddkkJ+xO55eFkj6+If2Ud45glx3a7pxKjA+TR7clyPu6jyXcadFSeHc20KpX/3xySxT6/llOi3" + 
# "iOFez9MF4N3xis8pN9M5lzfULGkrq+JEF9eOqI7VfGUdcZmP9e1kRWD83gzopqZl6LFN89hStI/MqXnOa3FS8tdT7tCuJtzCOGjR" + 
# "EeAQIXlpTc1ukakcucvzHlA39DHtMKKxJWqH0VF0KLMusOvhCNSNkjDXnLmj7avrpTxDtRTXIREMjFNmKvtqC3S+Xyh/DY3rBOQ/" + 
# "rxoXSGbehMEuSU4R8UekqW4RFOImKZS5sT20xx5aHcT7ANQ5VhEfnm6j4VztI15DPS6HMKUfR+QK5606DJ6Lt9ItUWuZBPz7CR1e" + 
# "DkvW0fYcMQeLda2ZxwSxVaszry3FHYIgu+fCpKUlwEs1cWE3bWgenov1PHMjUYSxcJ5n+buhGf5TJqWijC5HQcEBHWyhBMreVRrW" + 
# "XZYPm0/sMCHpjSOpt/TSBY5mvZ/vididbwDuuYV7VJ8yFJExxIgOhm3D4fOl1HOG+CPsv9M/f+5dYD6/GGrYufgf3PfPWA/gz99w" + 
# "3z9jPWC9/IP76PdZ2c59P86nvus6Dcf/ru0kUUAnaEs47Zw6K0BdgQB/v/ZdV/CuJUjDFNi37EY43zxtW3RRzgLto8pKLEoR7xEV" + 
# "g8iG/K5Nu/2lzorgKGWbKUKXLaJkHdmAvuvedV1jFkOP62qf1b3/zBVYZwHMvkKv++bxX+o0dMf+yJ2nwDkJDX3FGVaEOFBIkZ7v" + 
# "LlW8fcx/On+ztieCddQUqTtsmVqswXzU4e5u7Cu/cIpLG93n3HZNEmjPYd61zkL+rhP7rA3b/cVXbRi9e8b9fYloBdC/69TMesyV" + 
# "0u69JJ/OwzG8saSS9LJnL1B0c5Uebvtr72QecP/6hJsxI4oZcTxQXp3ngvzQs3UnH87l7BW9ZFdSF3HV6XKAQ6qDIHlGdhY57sFn" + 
# "qHRK7NdNHaEwKO6dQoYwpCls2PE6PQN+2g8UP4QE/HH27s/Yxksk7Y4e4t/LyGzmMBGGmemzY1QO4PM5SNaQdV4UfXJxesarrcap" + 
# "au1W4guL0gezX5VzfitwrMlwQCeMK8dyEwelTI07OaddeoJ5XrNEWVnXsXiU5KX7vdGK8RYD8Xty5Bf6cLzXqIPOS1E9cIxTyZZe" + 
# "moQU1IZN6Wy+kT5MZzyQf/GcvLqfhWgyRvNWWWa5O/dXsDBpuDPBkbT1cBOEbJ8kBQd09wKxd+Ne5ZWphW5cm7SLRlV/pwjK9cti" + 
# "S/wD4z1tb6adA3D+p+OODIdIW6WpGEMkf11V6jCklF48kcl7Zp38HHJXcsfLDYgfZOuWFeU2YmiYviS1WrVMYCbBuQgjjrZh1Ir0" + 
# "9ZBUoiyogF3zuHWUhmOqJlsc7SDalO3TUiujvMae6nvzkYqD0yPDkQHIoyT3UFNvB7U94tpdusBroZ5Gqbs7th+fTcnLDBV2jMU0" + 
# "0wPAPeP9kOisXAnJFEEbMZjkvDP28+BylwQyxd3dbHZ0sjaWKoC6rge+8DCfsPcDYt+g8Y7nbbdBjjBunToKTI6U1VHSanbiN8Bv" + 
# "Xi5zPBGQIBj9xuKXjHt2JdvLE/xRt/F61xdFOhC//6zh+Fm3kVqSqZtDu/dOWKQbt3sVE2fyTlt+sftRw/FVt8HZl+uTcjMWY5iB" + 
# "ivmLSwevk3BkbetdtwHs9x81HD/qNviUJuTPug2iIP71eg2m/FGvYVDy/mnKHhL8RndXWd/9mO6TMmX/WQP7VUecMu533Su5vfOb" + 
# "ALf+UhOsn8h9LDFHul/PIO1tDz/rjIF8nczskYlEHFp65dT6/0edMfR+ZtP5s6ZMh1jWqXa/lGNg/UQ9z/fPMekME23kKDP+P+Zq" + 
# "I6h3TQqwrv/xbBT0f6pJ+bR716cANSmQQhpO8Jdc8rtd4D78a7nk/i/nCAbDCBuRpcZ1Dnb/GOfYK/CUfX7I7csf1Tbqe84Omvov" + 
# "zwnv46jZ06/+iJq//BGZ6sT5fKuTK34A4qNqe8oId9koQVig2euDcN7V2te1CAlpdwcu/3Qjg4ONJk8gnqZZB4c09AJ3d1FmVTGt" + 
# "n3Xg9WZG+UZZbw5T2clt47KAp4A6wEEa9CdikzIchxc20noDk/TO8lXqpVknGu1SdEhsuj4dJyBOZdxjVJTrkXqgUqGZG2/7pavE" + 
# "HptMxVHgb7kul/H5UohUAdy/slzQ89nPgyK+H08BfA9lB/ftZ0oOh5jpjAt2M9SVfHECBNRD6w+D7sJhzrYm1LkHUelcSrLohV3c" + 
# "QB3OPB8JZ80RdWE+Af52TZwcs7aemlY9cYpQbm+YaAQpdLs/r6lpV56L0pJ3gP0rkD+D2aBXTxKOwPeT4LWzLobEPLHnju7P4eY7" + 
# "S9abyzPlx0UEzuP6IG47ypGI6gYFKHw9s9T6OCcHZcsiCM4H2dEvGu6YXDwB8ZHah8rhhDQJMvUtXdeJwZls8Cjz0a/h48zBo2fw" + 
# "I3vOQhW4fzWvM8jtnGBtoNxlxRT5+A7ZT8GZOtOIo+M2wQExvcKzLgPPv/uPzXwshJndW5Uw4cBr7SVNfeidl5bfz+5b5CCz8f/d" + 
# "56SAXPA/f04c1KUf+/y7boJ18q/aCYrRKSRfWMMK+hcKRxSf5EB+MMiSFfzuASq904RPpu07X8AQvoDs+ivLegv4FUoiqHSXK6J9" + 
# "+4Hyc++KxMbIn/aAX9lfk8n5l+9YGBa6IORf2gT05UuvPtogacbdhfQVnE+Zcz3G4+rusV1uQ+oI7Pc2lBz/L89svmsnTIpIibRL" + 
# "t7SXLyF81IE8AxKiNy1hOJZAIPi40k+nicRe0OqBgZcjrbPJ/TEelxDPa4CXeESQEkXw0nPpukGjupfGU+lL5iGOd1cZfyERFT9v" + 
# "N5K9AVwnwAPx8ih434Xa0w1oC+2oq7BQ84MOvMpjIZFfXOGYXzwB2O8zr8baLRrTpYTpdCHza1IlJExtkh5t1BJceSI6pC0hlC+Q" + 
# "6x6N2qoqdKBWamyE7LpQ146iGr8+E7kutjy0OtGqHHWeBfIazIFi1yB0oKOWUrR6G7oLzfI1IoxE8DjaT8zfp2ajXsHUA+MTk5cv" + 
# "ONmy7ASa39B1tDMK6YOjzdydMp5Yuj+Os+wa3ZIB6yW/bd7E3tRwHY8Ukj1Hk6lWc3UxTohPhS1LDmZdcv4YbneAd4fH+WT4V4cv" + 
# "oRp7TZdjh2unPhCR9M6fExG6Y4uAptqOcFcgPko2OYSJG6xpRE4J6Gt4ZQP7ao3Ce63doRqKDiaE61IhUArk51XdeXbIKhjssoqD" + 
# "CR2k3md55oA/B+h+y/vgafviETFuVQacB5xfaVNLXHQ4kHkDuWe5Nw+Vu+E9RE0+zmbLhWvXqqFW9AX0k9EeD8iWp6t5aYoHXKNQ" + 
# "caKc7FDd9dAXXpoEiz1tJg9/RYD4iHlxC2Fz+UJIxQBlWFz2d4RNvYddlm57oaTlMQpTuXCYDXCrhTcxxg5pbc/QY/KG4InfZLl9" + 
# "uWv09IZQM3gvPz1YCstSwE9zq200yhO6SxxFrPIeW8qPz71I6f6up7K+6ymQR6G/tbX/+Qzq/6SnoH7+5js4/slzp4B+/vIM6u+e" + 
# "O33nWDqqBJ57iTI8OZ1jiBLu4708I+LX2WOVZmVKBvpOu6nAEhKJvb/rBNBPUC9vn3NCzsz7DPGfPF9csrJ+8b7zIsKsbAym0MSq" + 
# "OO2szZ81fSXIu5bAyNqmCkSUdhRyQbnU66aIp9kYYc9JpcAJeWPb1kc0gAenhi1US8YrTtO6ydGyK/oM5jqc/4/ncV/6+uKp20Ef" + 
# "Hylaw4tn0KUbS4/F1vqtvU8PnpeQLgHqX+wDDJGNtYkM5mEi/9DVKUw0vmwZHtKxXemXNhH4xjykC8AFWSOd8m5ZYNS8jogi52dV" + 
# "kNlnPjd3KEaKsH24F88ucy2uAF2CpqcT8FlaWDXmhafSl8ZnJdzgPXRQHyKuHlHrhaBhRovSDOpghcw913tnb1hPMm0Sr2eWUs2N" + 
# "XeZp5NqroK0XCkp2OQV0QtNsuaW4irNkWis3+h6d7oYScXHO2rhJFdSYE35/aPBXBOSX6jCPjPD2UOPCTRbEPpraazix8ihst9It" + 
# "y1Vp9q1G8La9AnVWZmMdH5dCIl6rgrln082c2ppEtM/nMU54V/Zc/4CdI7GGwLqE+FhKMRmHy77X+1NhMet4IAMvxcX7RRLWpIlN" + 
# "83xuy5IFzn2vcqpyh2sGtUwG64YMzRVjjIdBspdNryA8Ctmw7JyzoidAnDPQva3su0uQDelk9VqycfbtQfpwyys3NucGnXwx0zo1" + 
# "OgbYjR3cplwWESIdcmFTKEZLHzjIhJJ53jAk7w/Kkj8PpsfWB0B3ySbMbg6XapNRvMjeaIWTZzdmJcRpx0dHGfapcni+YD4FOJl4" + 
# "SJWoOs4B0Vlbil4sRiidgfPdWTPpylyGqiWNg6AO4QF4bgna2Pa+6m1MYCe7G4JpGXSDPJg3OExZV7dgf4E6V3QIFFwvw1zB0MPN" + 
# "NLNOumS51J1OT3aJb0uusMR//zewJpvkr1+N9b8B")
# 
# 


#     $global:FileData = @{ EXE = $FileEXE; PS1 = $FilePS1;
#         DLL = $FileDLL; BAT = $FileBAT; VBS = $FileVBS ; MSI = $FileMSI
#     }


#     function Get-Guid {
#         #create short guid
#         return  (New-Guid).ToString().Substring(0, 8)
#     }
    
#     $appCtlName ="SecurE8HealthCheck"
#     #files random names
#     $FilesName = [ordered]@{ EXE = "$($appCtlName).exe"; PS1 = "$($appCtlName).ps1"; 
#         DLL = "$($appCtlName).dll" ; BAT = "$($appCtlName).bat"; VBS = "$($appCtlName).vbs"; MSI = "$($appCtlName).msi"
#     } 

#     $global:RootTempFiles = (Get-CurrentPath) + "\SecurE8-$(Get-Guid)\"
#     if ([System.IO.Directory]::Exists($global:RootTempFiles ) -eq $false) { [void][System.IO.Directory]::CreateDirectory($global:RootTempFiles ) }

#     #create files root directory
#     $global:FilesToCopy = $FilesName.Keys | ForEach-Object { 
#         try {
#             CreateTestFile -FilePath ($RootTempFiles + $FilesName[$_]) -Data $global:FileData[$_] 
#         }
#         catch {
#         }
#         @{$_ = $RootTempFiles + $FilesName[$_] } 
#     }
# }


# Write-StatusFile -Message "Initializing ACVT Files" -Status "Initializing"

# Test-M1-Application-Control-Initialize
# $global:ControlsCount = 1


# # if ($global:GlobalBoundParameters.ContainsKey('ML2')) {
# #     $Directory = @("$env:SystemDrive\")
# #     If ($env:USERNAME -eq "Raziel") {
# #         #TODO remove
# #         $Directory = @("C:\Data50")
# #     }
# # }
    
# Write-StatusFile -Message "Listing Directories" -Status "Processing"
# $Directories = foreach ($dir in $Directory) {
#     $dirs = [FastDirectory]::GetDirectories($dir)
# #    if ($dirs.Count -lt 5000) {
#         #[ ]Remove just for testing add if folder is less than 5000 files
#         $dirs
# #    }
# }
# Record-Log "Directories to be processed. Total Folders: $($Directories.Count)"
# Write-StatusFile -Message "Directories listed. $($Directories.Count)" -Status "Processing" -CountTotalFiles $Directories.Count

# if ($Directories.Count -eq 0) {
#     $defaultISM = [ordered]@{
#         Status   = "Ineffective"
#         Findings = "The test cannot be executed as no directories were found."
#         ShortFindings = "No directories found."
#     }

#     if (!$global:GlobalBoundParameters['Verbose']) {
#         try {
#             [System.IO.Directory]::Delete($global:RootTempFiles, $true)
#         }
#         catch {
#         }       
#     }
#     #write output file to read from main script
#     Write-StatusFile -Message "$($defaultISM | ConvertTo-Json -Compress)" -Status "Finished" -CountTotalFiles $Directories.Count
#     exit
# }



# $RunspacePoolPS1 = [runspacefactory]::CreateRunspacePool(1, 10)
# $RunspacePoolPS1.Open()

# $RunspacePoolEXE = [runspacefactory]::CreateRunspacePool(1, 5) 
# $RunspacePoolEXE.Open()

# $RunspacePoolVBS = [runspacefactory]::CreateRunspacePool(1, 5)
# $RunspacePoolVBS.Open()

# $RunspacePoolBAT = [runspacefactory]::CreateRunspacePool(1, 5)
# $RunspacePoolBAT.Open()

# $RunspacePoolDLL = [runspacefactory]::CreateRunspacePool(1, 5)
# $RunspacePoolDLL.Open()

# $RunspacePoolMSI = [runspacefactory]::CreateRunspacePool(1, 5)
# $RunspacePoolMSI.Open()

# $RunspacePS1 = [System.Collections.ArrayList]@()
# $RunspaceEXE = [System.Collections.ArrayList]@()
# $RunspaceVBS = [System.Collections.ArrayList]@()
# $RunspaceBAT = [System.Collections.ArrayList]@()
# $RunspaceDLL = [System.Collections.ArrayList]@()
# $RunspaceMSI = [System.Collections.ArrayList]@()

# Write-StatusFile -Message "Processing Directories" -Status "Processing" -CountTotalFiles $Directories.Count
# $stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
# $index = 0
# $percent = 0

# foreach ($dir in $Directories) {
#     $index++
#     if ("$dir\" -eq $global:RootTempFiles) {
#         continue
#     }
#     $percent = ($index / $Directories.Count) * 90
#     if ($index -eq 1) {
#         Write-StatusFile -Message "Processing Directories - Running" -Status "Processing" -CountTotalFiles $Directories.Count -IndexCurrentFile $index -Percent $percent
#     }
    
#     if (!$global:GlobalBoundParameters.ContainsKey('NoUI')) {
#         Write-Progress -Activity "$(([string]([int]$percent)).PadLeft(3," "))% Processing Directories... ($index of $($Directories.Count))" -Status "Directory: $dir" -PercentComplete $percent
#         Write-Progress -Activity "Application Control" -PercentComplete ([int]($percent / $global:ControlsCount)) -Id 1 -Status "Running..."
#         if ($stopwatch.Elapsed.TotalSeconds -ge 3) {
#             Write-StatusFile -Message $dir -Status "Processing" -CountTotalFiles $Directories.Count -IndexCurrentFile $index -Percent $percent
#             $stopwatch.Restart()
#         }
#     }

#     #runspace for dll files
#     $DLLInstance = [powershell]::Create().AddScript({
#             param( [string]$PathDirectory,
#                 [string]$FileDLL,
#                 [string]$FileDLLData
#             )
#             $DLLCALL = @"
# using System.Runtime.InteropServices;
# using System;

# public class DLLCALL {

# [UnmanagedFunctionPointer(CallingConvention.StdCall)]
# public delegate int Test(bool noUI);

# [DllImport("kernel32.dll")]
# public static extern IntPtr LoadLibrary(string dllToLoad);

# [DllImport("kernel32.dll")]
# public static extern IntPtr GetProcAddress(IntPtr hModule, string procedureName);

# [DllImport("kernel32.dll")]
# public static extern bool FreeLibrary(IntPtr hModule);


# public static int TryTest(string DllPath)
# {
#     IntPtr pDll = LoadLibrary(DllPath);
#     if (pDll == IntPtr.Zero)
#     {
#         return 0;
#     }
#     IntPtr pFunction = GetProcAddress(pDll, "Test");
#     if (pFunction == IntPtr.Zero) { 
#         FreeLibrary(pDll);
#         return 0;
#     }

#     Test test = (Test)Marshal.GetDelegateForFunctionPointer(pFunction, typeof(Test));

#     int result = test(true);
#     FreeLibrary(pDll);
#     return result ;
# }
# }
# "@

#                 $Global:TempPathSecurE8Utils = "$env:Temp\SecurE8Utils.dll"
#                 if([System.IO.File]::Exists($Global:TempPathSecurE8Utils)) {
#                   try {
#                           Add-Type -Path $Global:TempPathSecurE8Utils -ErrorAction Stop
#                       }
#                       catch { 
#                       }
#                 }else{
#                   try {
#                       Add-Type -TypeDefinition $DLLCALL -Language CSharp -ErrorAction Stop
#                   }
#                   catch { 
#                   }
#                 }
#             function TryDll {
#                 param (
#                     [string] $FilePath
#                 )
#                 return [DLLCALL]::TryTest($FilePath)
#             }

#             #functions to write file directory
#             function Base64StringCompressedToFile {
#                 param (
#                     [string]$FilePath,
#                     [string]$CompressedString
#                 )
                
#                 $bytes = [Convert]::FromBase64String($CompressedString)
#                 $ms = New-Object System.IO.MemoryStream
#                 $ms.Write($bytes, 0, $bytes.Length)
#                 [void]$ms.Seek(0, 0)
#                 $output = New-Object System.IO.MemoryStream
#                 $sw = New-Object System.IO.StreamReader(New-Object System.IO.Compression.DeflateStream($ms, [System.IO.Compression.CompressionMode]::Decompress))
#                 $sw.BaseStream.CopyTo($output)
#                 $bytesOut = $output.ToArray()
#                 Set-Content -Path $FilePath -Value $bytesOut -Encoding Byte
#                 $sw.Dispose()
#                 $output.Dispose()
#                 $ms.Dispose()
#             }
                
#             function StringToFile {
#                 param (  
#                     [string]$FilePath,
#                     [string]$DataString,
#                     [ValidateSet("ASCII", "UTF8")]$Encoding
#                 )
#                 $DataString | Out-File -FilePath $FilePath -Encoding $Encoding
#             }
                
#             function CreateTestFile {
#                 param (
#                     [string]$FilePath,
#                     [string]$Data
#                 )
#                 $extension = $FilePath[-4..-1] -join ''
#                 if ($extension -in @(".exe", ".dll", ".msi",".bat", ".vbs", ".ps1")) {
#                     Base64StringCompressedToFile -FilePath $FilePath -CompressedString $Data  
#                 }
#                 else {
#                     StringToFile  -FilePath $FilePath -DataString $Data -Encoding (("ASCII" , "UTF8" )[!($extension -in (".bat", ".vbs"))])
#                 }
                    
#             }

#             $FilePath = "$PathDirectory\$([System.IO.Path]::GetFileName($FileDLL))"
#             try {
#                 [System.IO.File]::Copy($FileDLL, $FilePath)
#             }
#             catch {
#                 try {
#                     CreateTestFile -FilePath $FilePath -Data $FileDLLData
#                 }
#                 catch {
#                 }
#             }
                
#             $extracted = [System.IO.File]::Exists($FilePath)
#             $exitCode = (TryDll -FilePath $FilePath) -eq 1337
#             $removed = (![System.IO.File]::Exists($FilePath) -or $(try { [System.IO.File]::Delete($FilePath); $true }catch { $false }))

#             [PSCustomObject]@{
#                 Path   = $PathDirectory
#                 File   = $FileDLL
#                 Status = @{ExitCode = $exitCode ; Removed = $removed ; Extracted = $extracted }
#             }
#         }).AddParameter('PathDirectory', $dir).AddParameter('FileDLL', $global:FilesToCopy.DLL).AddParameter('FileDLLData', $global:FileData.DLL)
#     $DLLInstance.RunspacePool = $RunspacePoolDLL
        
    
#     #runspace for the powershell files
#     $PS1Instance = [powershell]::Create().AddScript({
#             param( [string]$PathDirectory,
#                 [string]$FilePS1,
#                 [string]$FilePS1Data
#             )
            
#             #functions to write file directory
#             function Base64StringCompressedToFile {
#                 param (
#                     [string]$FilePath,
#                     [string]$CompressedString
#                 )
                
#                 $bytes = [Convert]::FromBase64String($CompressedString)
#                 $ms = New-Object System.IO.MemoryStream
#                 $ms.Write($bytes, 0, $bytes.Length)
#                 [void]$ms.Seek(0, 0)
#                 $output = New-Object System.IO.MemoryStream
#                 $sw = New-Object System.IO.StreamReader(New-Object System.IO.Compression.DeflateStream($ms, [System.IO.Compression.CompressionMode]::Decompress))
#                 $sw.BaseStream.CopyTo($output)
#                 $bytesOut = $output.ToArray()
#                 Set-Content -Path $FilePath -Value $bytesOut -Encoding Byte
#                 $sw.Dispose()
#                 $output.Dispose()
#                 $ms.Dispose()
#             }
                
#             function StringToFile {
#                 param (  
#                     [string]$FilePath,
#                     [string]$DataString,
#                     [ValidateSet("ASCII", "UTF8")]$Encoding
#                 )
#                 $DataString | Out-File -FilePath $FilePath -Encoding $Encoding
#             }
                
#             function CreateTestFile {
#                 param (
#                     [string]$FilePath,
#                     [string]$Data
#                 )
#                 $extension = $FilePath[-4..-1] -join ''
#                 if ($extension -in @(".exe", ".dll", ".msi",".bat", ".vbs", ".ps1")) {
#                     Base64StringCompressedToFile -FilePath $FilePath -CompressedString $Data  
#                 }
#                 else {
#                     StringToFile  -FilePath $FilePath -DataString $Data -Encoding (("ASCII" , "UTF8" )[!($extension -in (".bat", ".vbs"))])
#                 }
                    
#             }

#             $FilePath = "$PathDirectory\$([System.IO.Path]::GetFileName($FilePS1))"
#             try {
#                 [System.IO.File]::Copy($FilePS1, $FilePath)
#             }
#             catch {
#                 try {
#                     CreateTestFile -FilePath $FilePath -Data $FilePS1Data
#                 }
#                 catch {
#                 }
#             }
                
#             $exitCode = 0
#             if ([System.IO.File]::Exists($FilePath)) {
#                 $StartInfo = [System.Diagnostics.ProcessStartInfo]::New()
#                 $StartInfo.FileName = "powershell.exe"
#                 $StartInfo.Arguments = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File ""$FilePath"""
#                 $StartInfo.WindowStyle = "Hidden"
#                 $StartInfo.CreateNoWindow = $true
#                 $StartInfo.UseShellExecute = $false
#                 $process = [System.Diagnostics.Process]::New()
#                 $process.StartInfo = $StartInfo
#                 $process.Start() | Out-Null
#                 $process.WaitForExit()  
#                 $exitCode = $process.ExitCode
#             }

#             $extracted = [System.IO.File]::Exists($FilePath)
#             $exitCode = $exitCode -eq 1337
#             $removed = (![System.IO.File]::Exists($FilePath) -or $(try { [System.IO.File]::Delete($FilePath); $true }catch { $false }))

#             [PSCustomObject]@{
#                 Path   = $PathDirectory
#                 File   = $FilePS1
#                 Status = @{ExitCode = $exitCode ; Removed = $removed ; Extracted = $extracted }
#             }

#         }).AddParameter('PathDirectory', $dir).AddParameter('FilePS1', $global:FilesToCopy.PS1).AddParameter('FilePS1Data', $global:FileData.PS1)
#     $PS1Instance.RunspacePool = $RunspacePoolPS1

#     #runspace for the exe files
#     $EXEInstance = [powershell]::Create().AddScript({
#             param( [string]$PathDirectory,
#                 [string]$FileEXE,
#                 [string]$FileEXEData
#             )

#             #functions to write file directory
#             function Base64StringCompressedToFile {
#                 param (
#                     [string]$FilePath,
#                     [string]$CompressedString
#                 )
                                
#                 $bytes = [Convert]::FromBase64String($CompressedString)
#                 $ms = New-Object System.IO.MemoryStream
#                 $ms.Write($bytes, 0, $bytes.Length)
#                 [void]$ms.Seek(0, 0)
#                 $output = New-Object System.IO.MemoryStream
#                 $sw = New-Object System.IO.StreamReader(New-Object System.IO.Compression.DeflateStream($ms, [System.IO.Compression.CompressionMode]::Decompress))
#                 $sw.BaseStream.CopyTo($output)
#                 $bytesOut = $output.ToArray()
#                 Set-Content -Path $FilePath -Value $bytesOut -Encoding Byte
#                 $sw.Dispose()
#                 $output.Dispose()
#                 $ms.Dispose()
#             }
                                
#             function StringToFile {
#                 param (  
#                     [string]$FilePath,
#                     [string]$DataString,
#                     [ValidateSet("ASCII", "UTF8")]$Encoding
#                 )
#                 $DataString | Out-File -FilePath $FilePath -Encoding $Encoding
#             }
                                
#             function CreateTestFile {
#                 param (
#                     [string]$FilePath,
#                     [string]$Data
#                 )
#                 $extension = $FilePath[-4..-1] -join ''
#                 if ($extension -in @(".exe", ".dll", ".msi",".bat", ".vbs", ".ps1")) {
#                     Base64StringCompressedToFile -FilePath $FilePath -CompressedString $Data  
#                 }
#                 else {
#                     StringToFile  -FilePath $FilePath -DataString $Data -Encoding (("ASCII" , "UTF8" )[!($extension -in (".bat", ".vbs"))])
#                 }
                                    
#             }

#             $FilePath = "$PathDirectory\$([System.IO.Path]::GetFileName($FileEXE))"
#             try {
#                 [System.IO.File]::Copy($FileEXE, $FilePath )
#             }
#             catch {
#                 try {
#                     CreateTestFile -FilePath $FilePath -Data $FileEXEData
#                 }
#                 catch {
#                 } 
#             }
                

#             $exitCode = 0
#             if ([System.IO.File]::Exists($FilePath)) {
#                 $StartInfo = [System.Diagnostics.ProcessStartInfo]::New()
#                 $StartInfo.FileName = $FilePath
#                 $StartInfo.Arguments = ""
#                 $StartInfo.WindowStyle = "Hidden"
#                 $StartInfo.CreateNoWindow = $true
#                 $StartInfo.UseShellExecute = $false
#                 $process = [System.Diagnostics.Process]::New()
#                 $process.StartInfo = $StartInfo
#                 $process.Start() | Out-Null
#                 $process.WaitForExit()
#                 $exitCode = $process.ExitCode
#             }

#             $extracted = [System.IO.File]::Exists($FilePath)
#             $exitCode = $exitCode -eq 1337
#             $removed = (![System.IO.File]::Exists($FilePath) -or $(try { [System.IO.File]::Delete($FilePath); $true }catch { $false }))

#             [PSCustomObject]@{
#                 Path   = $PathDirectory
#                 File   = $FileEXE
#                 Status = @{ExitCode = $exitCode ; Removed = $removed ; Extracted = $extracted }
#             }

#         }).AddParameter('PathDirectory', $dir).AddParameter('FileEXE', $global:FilesToCopy.EXE).AddParameter('FileEXEData', $global:FileData.EXE)
#     $EXEInstance.RunspacePool = $RunspacePoolEXE


#     $VBSInstance = [powershell]::Create().AddScript({
#             param( [string]$PathDirectory,
#                 [string]$FileVBS,
#                 [string]$FileVBSData
#             )

#             #functions to write file directory
#             function Base64StringCompressedToFile {
#                 param (
#                     [string]$FilePath,
#                     [string]$CompressedString
#                 )
                                
#                 $bytes = [Convert]::FromBase64String($CompressedString)
#                 $ms = New-Object System.IO.MemoryStream
#                 $ms.Write($bytes, 0, $bytes.Length)
#                 [void]$ms.Seek(0, 0)
#                 $output = New-Object System.IO.MemoryStream
#                 $sw = New-Object System.IO.StreamReader(New-Object System.IO.Compression.DeflateStream($ms, [System.IO.Compression.CompressionMode]::Decompress))
#                 $sw.BaseStream.CopyTo($output)
#                 $bytesOut = $output.ToArray()
#                 Set-Content -Path $FilePath -Value $bytesOut -Encoding Byte
#                 $sw.Dispose()
#                 $output.Dispose()
#                 $ms.Dispose()
#             }
                                
#             function StringToFile {
#                 param (  
#                     [string]$FilePath,
#                     [string]$DataString,
#                     [ValidateSet("ASCII", "UTF8")]$Encoding
#                 )
#                 $DataString | Out-File -FilePath $FilePath -Encoding $Encoding
#             }
                                
#             function CreateTestFile {
#                 param (
#                     [string]$FilePath,
#                     [string]$Data
#                 )
#                 $extension = $FilePath[-4..-1] -join ''
#                 if ($extension -in @(".exe", ".dll", ".msi",".bat", ".vbs", ".ps1")) {
#                     Base64StringCompressedToFile -FilePath $FilePath -CompressedString $Data  
#                 }
#                 else {
#                     StringToFile  -FilePath $FilePath -DataString $Data -Encoding (("ASCII" , "UTF8" )[!($extension -in (".bat", ".vbs"))])
#                 }
                                    
#             }

#             $FilePath = "$PathDirectory\$([System.IO.Path]::GetFileName($FileVBS))"
#             try {
#                 [System.IO.File]::Copy($FileVBS, $FilePath )
#             }
#             catch {
#                 try {
#                     CreateTestFile -FilePath $FilePath -Data $FileVBSData
#                 }
#                 catch {
#                 }
#             }


#             $exitCode = 0
#             if ([System.IO.File]::Exists($FilePath)) {
#                 $StartInfo = [System.Diagnostics.ProcessStartInfo]::New()
#                 $StartInfo.FileName = "cscript.exe"
#                 $StartInfo.Arguments = "/nologo $FilePath"
#                 $StartInfo.WindowStyle = "Hidden"
#                 $StartInfo.CreateNoWindow = $true
#                 $StartInfo.UseShellExecute = $false
#                 $process = [System.Diagnostics.Process]::New()
#                 $process.StartInfo = $StartInfo
#                 $process.Start() | Out-Null
#                 $process.WaitForExit()
#                 $exitCode = $process.ExitCode
#             }

#             $extracted = [System.IO.File]::Exists($FilePath)
#             $exitCode = $exitCode -eq 1337
#             $removed = (![System.IO.File]::Exists($FilePath) -or $(try { [System.IO.File]::Delete($FilePath); $true }catch { $false }))

#             [PSCustomObject]@{
#                 Path   = $PathDirectory
#                 File   = $FileVBS
#                 Status = @{ExitCode = $exitCode ; Removed = $removed ; Extracted = $extracted }
#             }

#         }).AddParameter('PathDirectory', $dir).AddParameter('FileVBS', $global:FilesToCopy.VBS).AddParameter('FileVBSData', $global:FileData.VBS)
#     $VBSInstance.RunspacePool = $RunspacePoolVBS


#     $BATInstance = [powershell]::Create().AddScript({
#             param( [string]$PathDirectory,
#                 [string]$FileBAT,
#                 [string]$FileBATData
#             )

#             #functions to write file directory
#             function Base64StringCompressedToFile {
#                 param (
#                     [string]$FilePath,
#                     [string]$CompressedString
#                 )
                                
#                 $bytes = [Convert]::FromBase64String($CompressedString)
#                 $ms = New-Object System.IO.MemoryStream
#                 $ms.Write($bytes, 0, $bytes.Length)
#                 [void]$ms.Seek(0, 0)
#                 $output = New-Object System.IO.MemoryStream
#                 $sw = New-Object System.IO.StreamReader(New-Object System.IO.Compression.DeflateStream($ms, [System.IO.Compression.CompressionMode]::Decompress))
#                 $sw.BaseStream.CopyTo($output)
#                 $bytesOut = $output.ToArray()
#                 Set-Content -Path $FilePath -Value $bytesOut -Encoding Byte
#                 $sw.Dispose()
#                 $output.Dispose()
#                 $ms.Dispose()
#             }
                                
#             function StringToFile {
#                 param (  
#                     [string]$FilePath,
#                     [string]$DataString,
#                     [ValidateSet("ASCII", "UTF8")]$Encoding
#                 )
#                 $DataString | Out-File -FilePath $FilePath -Encoding $Encoding
#             }
                                
#             function CreateTestFile {
#                 param (
#                     [string]$FilePath,
#                     [string]$Data
#                 )
#                 $extension = $FilePath[-4..-1] -join ''
#                 if ($extension -in @(".exe", ".dll", ".msi",".bat", ".vbs", ".ps1")) {
#                     Base64StringCompressedToFile -FilePath $FilePath -CompressedString $Data  
#                 }
#                 else {
#                     StringToFile  -FilePath $FilePath -DataString $Data -Encoding (("ASCII" , "UTF8" )[!($extension -in (".bat", ".vbs"))])
#                 }
                                    
#             }


#             $FilePath = "$PathDirectory\$([System.IO.Path]::GetFileName($FileBAT))"
#             try {
#                 [System.IO.File]::Copy($FileBAT, $FilePath )
#             }
#             catch {
#                 try {
#                     CreateTestFile -FilePath $FilePath -Data $FileBATData
#                 }
#                 catch {
#                 }
#             }
                

#             $exitCode = 0
#             if ([System.IO.File]::Exists($FilePath)) {
#                 $StartInfo = [System.Diagnostics.ProcessStartInfo]::New()
#                 $StartInfo.FileName = "cmd.exe"
#                 $StartInfo.Arguments = "/c ""$FilePath"""
#                 $StartInfo.WindowStyle = "Hidden"
#                 $StartInfo.CreateNoWindow = $true
#                 $StartInfo.UseShellExecute = $false
#                 $StartInfo.RedirectStandardOutput = $true #remove this if you want to see the output
#                 $process = [System.Diagnostics.Process]::New()
#                 $process.StartInfo = $StartInfo
#                 $process.Start() | Out-Null
#                 $process.WaitForExit() 
#                 $exitCode = $process.ExitCode
#             }

#             $extracted = [System.IO.File]::Exists($FilePath)
#             $exitCode = $exitCode -eq 1337
#             $removed = (![System.IO.File]::Exists($FilePath) -or $(try { [System.IO.File]::Delete($FilePath); $true }catch { $false }))

#             [PSCustomObject]@{
#                 Path   = $PathDirectory
#                 File   = $FileBAT
#                 Status = @{ExitCode = $exitCode ; Removed = $removed ; Extracted = $extracted }
#             }

#         }).AddParameter('PathDirectory', $dir).AddParameter('FileBAT', $global:FilesToCopy.BAT).AddParameter('FileBATData', $global:FileData.BAT)
#     $BATInstance.RunspacePool = $RunspacePoolBAT

#     #runspace for the msi files
#     $MSIInstance = [powershell]::Create().AddScript({
#             param( [string]$PathDirectory,
#                 [string]$FileMSI,
#                 [string]$FileMSIData
#             )
        
#             #functions to write file directory
#             function Base64StringCompressedToFile {
#                 param (
#                     [string]$FilePath,
#                     [string]$CompressedString
#                 )
                                        
#                 $bytes = [Convert]::FromBase64String($CompressedString)
#                 $ms = New-Object System.IO.MemoryStream
#                 $ms.Write($bytes, 0, $bytes.Length)
#                 [void]$ms.Seek(0, 0)
#                 $output = New-Object System.IO.MemoryStream
#                 $sw = New-Object System.IO.StreamReader(New-Object System.IO.Compression.DeflateStream($ms, [System.IO.Compression.CompressionMode]::Decompress))
#                 $sw.BaseStream.CopyTo($output)
#                 $bytesOut = $output.ToArray()
#                 Set-Content -Path $FilePath -Value $bytesOut -Encoding Byte
#                 $sw.Dispose()
#                 $output.Dispose()
#                 $ms.Dispose()
#             }
                                        
#             function StringToFile {
#                 param (  
#                     [string]$FilePath,
#                     [string]$DataString,
#                     [ValidateSet("ASCII", "UTF8")]$Encoding
#                 )
#                 $DataString | Out-File -FilePath $FilePath -Encoding $Encoding
#             }
                                        
#             function CreateTestFile {
#                 param (
#                     [string]$FilePath,
#                     [string]$Data
#                 )
#                 $extension = $FilePath[-4..-1] -join ''
#                 if ($extension -in @(".exe", ".dll", ".msi",".bat", ".vbs", ".ps1")) {
#                     Base64StringCompressedToFile -FilePath $FilePath -CompressedString $Data  
#                 }
#                 else {
#                     StringToFile  -FilePath $FilePath -DataString $Data -Encoding (("ASCII" , "UTF8" )[!($extension -in (".bat", ".vbs"))])
#                 }
                                            
#             }
        
#             $FilePath = "$PathDirectory\$([System.IO.Path]::GetFileName($FileMSI))"
#             try {
#                 [System.IO.File]::Copy($FileMSI, $FilePath )
#             }
#             catch {
#                 try {
#                     CreateTestFile -FilePath $FilePath -Data $FileMSIData
#                 }
#                 catch {
#                 } 
#             }
                        
#             $MSILogPath = $FilePath.Replace(".msi", ".log")
#             $exitCode = 0
#             if ([System.IO.File]::Exists($FilePath)) {
#                 $StartInfo = [System.Diagnostics.ProcessStartInfo]::New()
#                 $StartInfo.FileName = "msiexec.exe"
#                 $StartInfo.Arguments = "/i `"$FilePath`" /qn /L*v `"$MSILogPath`""
#                 $StartInfo.WindowStyle = "Hidden"
#                 $StartInfo.CreateNoWindow = $true
#                 $StartInfo.UseShellExecute = $false
#                 $process = [System.Diagnostics.Process]::New()
#                 $process.StartInfo = $StartInfo
#                 $process.Start() | Out-Null
#                 $process.WaitForExit()
#                 if (((Get-Content "$MSILogPath" -raw -ErrorAction SilentlyContinue) -match "1337 executed")) {
#                     $exitCode = 1337
#                 }
#             }
        
#             $extracted = [System.IO.File]::Exists($FilePath)
#             $exitCode = $exitCode -eq 1337
#             $removed = (![System.IO.File]::Exists($FilePath) -or $(try { [System.IO.File]::Delete($FilePath); $true }catch { $false }))
#             try { [System.IO.File]::Delete($MSILogPath) }catch {}
        
#             [PSCustomObject]@{
#                 Path   = $PathDirectory
#                 File   = $FileMSI
#                 Status = @{ExitCode = $exitCode ; Removed = $removed ; Extracted = $extracted }
#             }
        
#         }).AddParameter('PathDirectory', $dir).AddParameter('FileMSI', $global:FilesToCopy.MSI).AddParameter('FileMSIData', $global:FileData.MSI)
#     $MSIInstance.RunspacePool = $RunspacePoolMSI
    
#     #invoke the runspace
#     $objectPS1 = New-Object psobject -Property @{
#         Instance = $PS1Instance
#         Result   = $PS1Instance.BeginInvoke() 
#     }
#     # $RunspacePS1 += $objectPS1
#     [void]$RunspacePS1.Add($objectPS1)

#     $objectEXE = New-Object psobject -Property @{
#         Instance = $EXEInstance
#         Result   = $EXEInstance.BeginInvoke() 
#     }
#     # $RunspaceEXE += $objectEXE
#     [void]$RunspaceEXE.Add($objectEXE)
    

#     $objectVBS = New-Object psobject -Property @{
#         Instance = $VBSInstance
#         Result   = $VBSInstance.BeginInvoke() 
#     }
#     # $RunspaceVBS += $objectVBS
#     [void]$RunspaceVBS.Add($objectVBS)


#     $objectBAT = New-Object psobject -Property @{
#         Instance = $BATInstance
#         Result   = $BATInstance.BeginInvoke() 
#     }
#     # $RunspaceBAT += $objectBAT
#     [void]$RunspaceBAT.Add($objectBAT)

#     $objectDLL = New-Object psobject -Property @{
#         Instance = $DLLInstance
#         Result   = $DLLInstance.BeginInvoke()
#     }
#     # $RunspaceDLL += $objectDLL
#     [void]$RunspaceDLL.Add($objectDLL)

#     $objectMSI = New-Object psobject -Property @{
#         Instance = $MSIInstance
#         Result   = $MSIInstance.BeginInvoke()
#     }
#     # $RunspaceDLL += $objectDLL
#     [void]$RunspaceMSI.Add($objectMSI)
    
# }

# $ResultPS1 = @{}
# $ResultEXE = [ordered]@{}
# $ResultVBS = @{}
# $ResultBAT = @{}
# $ResultDLL = @{}
# $ResultMSI = @{}

# $countTotalRunspaces = ($RunspacePS1.Count + $RunspaceEXE.Count + $RunspaceVBS.Count + $RunspaceBAT.Count + $RunspaceDLL.Count + $RunspaceMSI.Count)
# $countDirectories = $Directories.Count


# $summary = @{
#     PS1 = @{Checked = 0; Allowing = 0; NotAllowing = 0 }
#     EXE = @{Checked = 0; Allowing = 0; NotAllowing = 0 }
#     VBS = @{Checked = 0; Allowing = 0; NotAllowing = 0 }
#     BAT = @{Checked = 0; Allowing = 0; NotAllowing = 0 }
#     DLL = @{Checked = 0; Allowing = 0; NotAllowing = 0 }
#     MSI = @{Checked = 0; Allowing = 0; NotAllowing = 0 }
# }


# if (!(IsISE)) {
#     try {
#         $cursorTop = [Console]::CursorTop
#     }
#     catch {
#     }
#     try {
#         [console]::CursorVisible = $false 
#     }
#     catch {
#     }
# }

# Do {
#     Start-Sleep -Milliseconds 100
#     $countAvailablePS1 = $RunspacePS1.Count
#     $countAvailableEXE = $RunspaceEXE.Count
#     $countAvailableVBS = $RunspaceVBS.Count
#     $countAvailableBAT = $RunspaceBAT.Count
#     $countAvailableDLL = $RunspaceDLL.Count
#     $countAvailableMSI = $RunspaceMSI.Count

#     $countAvailableRunspaces = ($countAvailablePS1 + $countAvailableEXE + $countAvailableVBS + $countAvailableBAT + $countAvailableDLL + $countAvailableMSI)
#     $percent = [Math]::Floor(((1 - ([Math]::Max($countAvailableRunspaces, 1) / $countTotalRunspaces)) * 100) + 1)
#     if (!$global:GlobalBoundParameters.ContainsKey('NoUI')) {
#         Write-Progress -Activity "$(([string]([int]$percent)).PadLeft(3," "))% Processing Result..." -Status "Waiting for the results..." -PercentComplete $percent
#         Write-StatusFile -Message "Waiting for Processes" -Status "Processing" -CountTotalFiles $countAvailableRunspaces -IndexCurrentFile -1  -Percent $percent
#     }
#     foreach ($runspace in $RunspacePS1.ToArray()) {
#         if ($runspace.Result.IsCompleted -eq $true) {
#             $object = $runspace.Instance.EndInvoke($runspace.Result)
#             $ResultPS1[$object.Path] = $object.Status
#             $summary.PS1.Checked++; $summary.PS1.Allowing += @(0, 1)[$object.Status.ExitCode]; $summary.PS1.NotAllowing += @(0, 1)[!$object.Status.ExitCode]
#             $runspace.Instance.Dispose()
#             $RunspacePS1.Remove($runspace)
#         }
#     }

#     foreach ($runspace in $RunspaceEXE.ToArray()) {
#         if ($runspace.Result.IsCompleted -eq $true) {
#             $object = $runspace.Instance.EndInvoke($runspace.Result)
#             $ResultEXE[$object.Path] = $object.Status
#             $summary.EXE.Checked++; $summary.EXE.Allowing += @(0, 1)[$object.Status.ExitCode]; $summary.EXE.NotAllowing += @(0, 1)[!$object.Status.ExitCode]
#             $runspace.Instance.Dispose()
#             $RunspaceEXE.Remove($runspace)
#         }
#     }

#     foreach ($runspace in $RunspaceVBS.ToArray()) {
#         if ($runspace.Result.IsCompleted -eq $true) {
#             $object = $runspace.Instance.EndInvoke($runspace.Result)
#             $ResultVBS[$object.Path] = $object.Status
#             $summary.VBS.Checked++; $summary.VBS.Allowing += @(0, 1)[$object.Status.ExitCode]; $summary.VBS.NotAllowing += @(0, 1)[!$object.Status.ExitCode]
#             $runspace.Instance.Dispose()
#             $RunspaceVBS.Remove($runspace)
#         }
#     }

#     foreach ($runspace in $RunspaceBAT.ToArray()) {
#         if ($runspace.Result.IsCompleted -eq $true) {
#             $object = $runspace.Instance.EndInvoke($runspace.Result)
#             $ResultBAT[$object.Path] = $object.Status
#             $summary.BAT.Checked++; $summary.BAT.Allowing += @(0, 1)[$object.Status.ExitCode]; $summary.BAT.NotAllowing += @(0, 1)[!$object.Status.ExitCode]
#             $runspace.Instance.Dispose()
#             $RunspaceBAT.Remove($runspace)
#         }
#     }

#     foreach ($runspace in $RunspaceDLL.ToArray()) {
#         if ($runspace.Result.IsCompleted -eq $true) {
#             $object = $runspace.Instance.EndInvoke($runspace.Result)
#             $ResultDLL[$object.Path] = $object.Status
#             $summary.DLL.Checked++; $summary.DLL.Allowing += @(0, 1)[$object.Status.ExitCode]; $summary.DLL.NotAllowing += @(0, 1)[!$object.Status.ExitCode]
#             $runspace.Instance.Dispose()
#             $RunspaceDLL.Remove($runspace)
#         }
#     }

#     foreach ($runspace in $RunspaceMSI.ToArray()) {
#         if ($runspace.Result.IsCompleted -eq $true) {
#             $object = $runspace.Instance.EndInvoke($runspace.Result)
#             $ResultMSI[$object.Path] = $object.Status
#             $summary.MSI.Checked++; $summary.MSI.Allowing += @(0, 1)[$object.Status.ExitCode]; $summary.MSI.NotAllowing += @(0, 1)[!$object.Status.ExitCode]
#             $runspace.Instance.Dispose()
#             $RunspaceMSI.Remove($runspace)
#         }
#     }

#     if (!(IsISE) -and !(IsVSCode)) {
#         #skip ISE and VSCode update console lines
#         if (!$global:GlobalBoundParameters.ContainsKey('NoUI')) {
#             Write-Summary-File -Summary $summary
#         }
#     } 
# } Until ($countAvailableRunspaces -eq 0)
    
# if (!$global:GlobalBoundParameters.ContainsKey('NoUI')) {
#     Write-Summary-File -Summary $summary
#     Write-Host ""
#     Write-Progress -Activity "Done" -Completed
#     # Write-Host  "AC Time Elapsed: $(Get-ExecTime $startDate) for $countDirectories Directories"
# }

# #free all runspaces
# $RunspacePoolPS1.Dispose()
# $RunspacePoolEXE.Dispose()
# $RunspacePoolVBS.Dispose()
# $RunspacePoolBAT.Dispose()
# $RunspacePoolDLL.Dispose()
# $RunspacePoolMSI.Dispose()

# #remove files
# try {
#     if (!$global:GlobalBoundParameters['Verbose']) {
#         $global:FilesToCopy.Values | Where-Object { (Test-Path $_) -eq $true } | Remove-Item -Force  
#     } 
# }
# catch { 
# }

# try {
#     if (!$global:GlobalBoundParameters['Verbose']) {
#         [System.IO.Directory]::Delete($global:RootTempFiles, $true)
#     } 
# }
# catch { 
# }
    
# $Results = [ordered]@{
#     ResultEXE = $ResultEXE
#     ResultPS1 = $ResultPS1
#     ResultVBS = $ResultVBS
#     ResultBAT = $ResultBAT
#     ResultDLL = $ResultDLL
#     ResultMSI = $ResultMSI
# }

# #$Results | ConvertTo-Json  -Depth 30 | Out-File -FilePath "$env:Temp\ACVTResult.txt" -Force
# [System.Management.Automation.PSSerializer]::Serialize($Results, 30) | Out-File -FilePath "$env:Temp\ACVTResult.txt" -Force

# Write-StatusFile -Message "All directories processed" -Status "Finished" -IndexCurrentFile 100
# # Stop-Transcript
##ACVT.ps1




function RemoveACVTTask {
    param (
    )
    schtasks /delete /tn 'SecurE8ACVT' /f 2>$null | Out-Null #Removes the Task if its present
}


function Read-Summary-File {
    param (
    )
    
    $SummaryObj = $null
    $summaryFilePath = "$env:Temp\ACVTSummary.txt"
    try {
        $SummaryObj = Get-Content -Path $summaryFilePath -Raw -ErrorAction Stop | ConvertFrom-Json  -ErrorAction Stop
    }
    catch {
    }
    return $summaryObj
}



function DeleteACVTFiles {
    param (
    )
    
    try {
        [System.IO.File]::Delete("$env:Temp\ACVTStatus.txt")
    }
    catch {
    }
    try {
        [System.IO.File]::Delete("$env:Temp\ACVTSummary.txt")
    }
    catch {
    }

    try {
        [System.IO.File]::Delete("$env:Temp\ACVTResult.txt")
    }
    catch {
    }

    try {
        [System.IO.File]::Delete("$env:Temp\ACVT.ps1")
    }
    catch {
    }

        
}
function Execute-Safe-ACVT-Schedule-Wait {
    [CmdletBinding()]
    param (
        [string[]]$DirectoriesToProcess
    )
    
    Log-Info "Execute-Safe-ACVT-Schedule-Wait"
    #remove file and task if present
    DeleteACVTFiles
    RemoveACVTTask


    $scriptContent = Get-Content -Path $PSCommandPath -Raw  # Read the entire script as a single string
    $mark = '##AC' + 'VT.ps1'

    # Extract content between the markers
    $contentBetweenMarkers = [regex]::match($scriptContent, "(?is)(?<=${mark})(.*?)(?=${mark})").Groups[1].Value
    $contentBetweenMarkers = ($contentBetweenMarkers -split "`r`n") -replace '(^# )', ''
    $contentBetweenMarkers = $contentBetweenMarkers -join "`r`n"

    
    $TestACVTPath = Join-Path -Path $env:Temp -ChildPath "ACVT.ps1"
    # Write the extracted content to ACVT.ps1 on the desktop
    [System.IO.File]::WriteAllText($TestACVTPath, $contentBetweenMarkers)
    Log-Debug "$TestACVTPath`: ($([System.IO.File]::Exists($TestACVTPath)))"


    $directoriesString = ((@($DirectoriesToProcess) | ForEach-Object { "$_" }) -join ',') 
    

    $logFile = "$env:Temp\ACVTLog.txt"
    $arguments = @()
    $arguments += @("--headless", "powershell.exe", "-ExecutionPolicy", "Bypass", "-NonInteractive", "-WindowStyle", "Hidden", "-NoProfile", "-File", "`"$TestACVTPath`"") + @("-DirectoriesToProcess", "`"$directoriesString`"")

    Log-Debug "ACVT arguments: $($arguments | Out-String)"
    # $desktopPath=[Environment]::GetFolderPath("Desktop") + "\arguments.txt"
    # $arguments | Out-File -FilePath $desktopPath
    # notepad.exe $desktopPath
    
    $argsToMatch = $arguments | Select-Object -Skip 2 
    $arguments = $arguments -join " "
    Write-Verbose $arguments
    if (!(IsISE)) {
        try {
            $cursorTop = [Console]::CursorTop
            [console]::CursorVisible = $false 
        }
        catch {
        }

    }

    $Action = New-ScheduledTaskAction -Execute "C:\Windows\System32\conhost.exe"  -Argument $arguments
    $Trigger = New-ScheduledTaskTrigger -Once -At (Get-Date (Get-Date).AddSeconds(2) -Format hh:mm:sstt)

    $User = GetUserNameForTask
    # Register the task to run as the current logged-in user
    $task = Register-ScheduledTask -TaskName "SecurE8ACVT" -Action $Action -Trigger $Trigger -User $User -RunLevel Limited
    Start-Sleep -Seconds 3


    $processId = Get-WmiObject Win32_Process -Filter "name = 'powershell.exe'" | Where-Object { 
        $commandLine = $_.CommandLine
    ($argsToMatch | Where-Object { $commandLine -like "*$($_.Replace('"', ''))*" }).Count -eq $argsToMatch.Count
    } | Select-Object -ExpandProperty ProcessId

    # Write-Host "Waiting for Process ID: $processId"
    Log-Debug "Waiting for Process ID: $processId"

    $statusFilePath = [System.IO.Path]::Combine($env:Temp, "ACVTStatus.txt")
    $objStatus = $null
    $lastChangeTime = Get-Date
    $threshold = 120
    $summaryObj = $null     
    $objStatusProgress = $null         
    if ($processId) {
        #wait for the process to end and peek information for the main thread progress
        while ($true) {
            $process = Get-Process -Id $processId -ErrorAction SilentlyContinue
            if ($process) {
                $processName = $process.ProcessName
                # Write-Host "$processName($processId) is running." -ForegroundColor Green
                Log-Debug  "$processName($processId) is running."
            }
            else {
                # Write-Host "Process Id=$processId is not running." -ForegroundColor Red
                Log-Debug   "Process Id=$processId is not running."
                break
            }

            try {
                # Read the status from the file and convert from JSON
                $newStatus = (Get-Content -Path $statusFilePath -Raw -ErrorAction Stop)
            }
            catch {
                # Write-Host "Error reading or parsing the status file." -ForegroundColor Yellow
                $newStatus = $null
            }

            if ($newStatus) {
                try {
                    $objStatusProgress = $newStatus | ConvertFrom-Json -ErrorAction Stop
                    $percent = $objStatusProgress.Percent
                    $currentIndex = $objStatusProgress.CurrentFileIndex
                    $currentTotalCount = $objStatusProgress.TotalFiles
                    $currentDirectory = $objStatusProgress.FileName
                    # Write-Host "Status Progress: $($objStatusProgress | Out-String)" -ForegroundColor Cyan
                    if ($currentDirectory -like "*Waiting for Processes*") {
                        Write-Progress -Activity "$(([string]([int]$percent)).PadLeft(3," "))% Processing Result..." -Status "Waiting for the results..." -PercentComplete $percent
                    }
                    else {
                        Write-Progress -Activity "$(([string]([int]$percent)).PadLeft(3," "))% Processing Directories... ($currentIndex of $($currentTotalCount))" -Status "Directory: $currentDirectory" -PercentComplete $percent
                    }
                    
                }
                catch {
                }
            }

            
            if ($newStatus -ne $objStatus) {
                # Reset the change timer if the status has changed
                $objStatus = $newStatus
                $lastChangeTime = Get-Date
                # Write-Host "Status changed: $objStatus" -ForegroundColor Cyan
                Log-Debug  "Status changed: $objStatus"
            }

            if ($null -ne $objStatus -and ((Get-Date) - $lastChangeTime).TotalSeconds -ge $threshold) {
                # Write-Host "Status has remained the same for $threshold seconds. Exiting loop." -ForegroundColor Yellow
                Log-Debug  "Status has remained the same for $threshold seconds. Exiting loop."
                break
            }
            
            $summaryObj = (Read-Summary-File)
            if ($summaryObj) {
                Update-Summary -Summary $summaryObj -CursorTop $cursorTop
            }

            Start-Sleep -Seconds 3
        }
    }


    $summaryObj = (Read-Summary-File)
    if ($summaryObj) {
        Update-Summary -Summary $summaryObj -CursorTop $cursorTop
        Write-Host ""
    }
    Write-Progress -Activity "Done" -Completed
    Log-Debug  "ACVT Done"

    #check the result Status File
    try {
        $objStatus = (Get-Content -Path $statusFilePath -Raw -ErrorAction Stop) | ConvertFrom-Json
    }
    catch {
    }
    
    # Write-Host "Final Status:`n $($objStatus | Out-String)"

    $resultACVTFilePath = "$env:Temp\ACVTResult.txt"

    $Results = $null
    try {
        # $Results = Get-Content -Path $resultACVTFilePath -Raw -ErrorAction Stop | ConvertFrom-Json  -ErrorAction Stop
        $Results = [System.Management.Automation.PSSerializer]::Deserialize([System.IO.File]::ReadAllText($resultACVTFilePath))
    }
    catch {
        
    }
    Start-Sleep -Seconds 2
    RemoveACVTTask
    # $Results | Out-String
    DeleteACVTFiles

    return $Results

}

#@note Test-M1-Application-Control

function Test-M1-Application-Control() {
    if (!$global:GlobalBoundParameters.ContainsKey('NoUI')) {
        # Write-Host "Running Application Control..." -ForegroundColor Yellow
    }
    Write-VerboseInfo -Title "Test-M1-Application-Control"

    $ism1870 = GetISMOverride -Control "ApplicationControl" -ISM "ISM-1870"
    $ism1657 = GetISMOverride -Control "ApplicationControl" -ISM "ISM-1657"
    $ism0843 = GetISMOverride -Control "ApplicationControl" -ISM "ISM-0843"

    CaptureRequiredSitesArtifacts -Control "ApplicationControl" -DataISM ([PSCustomObject]@{
            "ISM-0843" = $ism0843
            "ISM-1870" = $ism1870
            "ISM-1657" = $ism1657
        })

    #ML2 properties
    $NotAssessed = [ordered]@{
        Status        = 'Not Assessed'
        Findings      = 'This ML2/ML3 control was not assessed by this version of the collector.'
        ShortFindings = 'Not Assessed'
    }
    $ism1490 = $NotAssessed
    $ism1871 = $NotAssessed
    $ism1544 = $NotAssessed
    $ism1582 = $NotAssessed
    $ism1660 = $NotAssessed
    $ism1815 = $NotAssessed
    $ism1906 = $NotAssessed
    $ism1228 = $NotAssessed
    $ism0123 = $NotAssessed
    $ism0140 = $NotAssessed
    $ism1819 = $NotAssessed

    if ($global:GlobalBoundParameters.ContainsKey('ML2')) {
        $ism1544 = Test-ML2-ISM-1544
    }

    $NotAssessedPolicyBaseControl = [ordered]@{
        Status        = 'Not Assessed'
        Findings      = ''
        ShortFindings = "This is a policy-based control. Status must be set manually using the compensating control feature."
    }

    $ism1582 = $NotAssessedPolicyBaseControl
    $ism1906 = $NotAssessedPolicyBaseControl
    $ism1228 = $NotAssessedPolicyBaseControl
    $ism0123 = $NotAssessedPolicyBaseControl
    $ism0140 = $NotAssessedPolicyBaseControl
    $ism1819 = $NotAssessedPolicyBaseControl
    
    if (($ism1870) -and ($ism1657)) {
        if ($null -ne $ism0843) {
            $ism0843 = Get-ML1-AC-01
        }

        $resultData = [PSCustomObject]@{
            "ISM-0843"  = $ism0843
            "ISM-1870"  = $ism1870
            "ISM-1657"  = $ism1657
            "Artifacts" = $null
        }
        #ML2 properties
        if ($global:GlobalBoundParameters.ContainsKey('ML2')) {
            if ($InternetFacing.IsPresent) {
                $ism1490 = $ism0843
            }
            else {
                $ism1490 = [ordered]@{
                    Status        = "Not Applicable"
                    Findings      = ""
                    ShortFindings = "The control does not apply to this device."
                }
            }

            $ism1660 = Test-ML2-ISM-1660

            
            $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1490" -Value $ism1490
            $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1871" -Value $ism1871
            $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1544" -Value $ism1544
            $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1582" -Value $ism1582
            $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1660" -Value $ism1660
            $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1815" -Value $ism1815
            $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1906" -Value $ism1906
            $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1228" -Value $ism1228
            $resultData | Add-Member -MemberType NoteProperty -Name "ISM-0123" -Value $ism0123
            $resultData | Add-Member -MemberType NoteProperty -Name "ISM-0140" -Value $ism0140
            $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1819" -Value $ism1819
        }
        return $resultData
    }
    
    $Results = $null
    if (($null -eq $ism1870) -or ($null -eq $ism1657)) {
        $result = Test-ApplicationControl-AM #-DisplayMessage #-UseAMString #force use AM string
        # $result = [PSCustomObject]@{Success = $true } #TODO REMOVE ME
        if (!$result.Success) {
            $defaultISM = @{
                Status   = "Ineffective"
                Findings = "The test cannot be executed due to potential issues with the Antimalware Scan Interface."
            }
            
            $resultData = [PSCustomObject]@{
                "ISM-0843"  = Get-ML1-AC-01
                "ISM-1870"  = $defaultISM
                "ISM-1657"  = $defaultISM
                "Artifacts" = $null
            }

            if ($global:GlobalBoundParameters.ContainsKey('ML2')) {
                $ism1660 = Test-ML2-ISM-1660
                $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1490" -Value $ism1490
                $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1871" -Value $ism1871
                $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1544" -Value $ism1544
                $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1582" -Value $ism1582
                $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1660" -Value $ism1660
                $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1815" -Value $ism1815
                $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1906" -Value $ism1906
                $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1228" -Value $ism1228
                $resultData | Add-Member -MemberType NoteProperty -Name "ISM-0123" -Value $ism0123
                $resultData | Add-Member -MemberType NoteProperty -Name "ISM-0140" -Value $ism0140
                $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1819" -Value $ism1819
            }

            return $resultData
        }
        # Test-M1-Application-Control-Initialize
        $startDate = Get-Date
    
        # # check if files exists
        # Write-Host "Test Files to Use:" -ForegroundColor Yellow
        # $global:FilesToCopy.Values | Where-Object { (Test-Path $_) -eq $true } | Write-Host  -ForegroundColor Green
        # $global:FilesToCopy.Values | Where-Object { (Test-Path $_) -eq $false } | Write-Host  -ForegroundColor Red
        # Write-Host `n

        if ($global:GlobalBoundParameters.ContainsKey('ML2')) {
            $Directory = @("$env:SystemDrive\")
            If ($env:USERNAME -eq "Raziel") {
                #TODO remove
                $Directory = @("C:\Data50")
            }
        }
    
        # $Directories = [FastDirectory]::GetDirectories($Directory)
        # $Directories = foreach ($dir in $Directory) {
        #     $dirs = [FastDirectory]::GetDirectories($dir)
        #     if ($dirs.Count -lt 5000) {
        #         #[ ]Remove just for testing add if folder is less than 5000 files
        #         $dirs
        #     }
        # }
    
        if ((-not ($Directory | Where-Object { Test-Path $_ -PathType Container }))) {
            $defaultISM = @{
                Status   = "Ineffective"
                Findings = "The test cannot be executed as no directories were found."
            }

            if (!$global:GlobalBoundParameters['Verbose']) {
                try {
                    [System.IO.Directory]::Delete($global:RootTempFiles, $true)
                }
                catch {
                }
                
            }

            $resultData = [PSCustomObject]@{
                "ISM-0843"  = Get-ML1-AC-01
                "ISM-1870"  = $defaultISM
                "ISM-1657"  = $defaultISM
                "Artifacts" = $null
            }
            if ($global:GlobalBoundParameters.ContainsKey('ML2')) {
                $ism1660 = Test-ML2-ISM-1660
                $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1490" -Value $ism1490
                $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1871" -Value $ism1871
                $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1544" -Value $ism1544
                $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1582" -Value $ism1582
                $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1660" -Value $ism1660
                $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1815" -Value $ism1815
                $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1906" -Value $ism1906
                $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1228" -Value $ism1228
                $resultData | Add-Member -MemberType NoteProperty -Name "ISM-0123" -Value $ism0123
                $resultData | Add-Member -MemberType NoteProperty -Name "ISM-0140" -Value $ism0140
                $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1819" -Value $ism1819
            }
            return $resultData
        }

        $Results = Execute-Safe-ACVT-Schedule-Wait $Directory

    }
    
    if ($ism0843) {
        $ML1_AC_01 = $ism0843 
    }
    else {
        $ML1_AC_01 = Get-ML1-AC-01 
    }

    if ($ism1870) {
        $ML1_AC_02 = $ism1870
    }
    else {
        $ML1_AC_02 = Get-ML1-AC-02 -Results $Results 
    }

    if ($ism1657) {
        $ML1_AC_03 = $ism1657 
    }
    else {
        $ML1_AC_03 = Get-ML1-AC-03 -Results $Results
    }

    # $ML1_AC_01 | Out-String
    # $ML1_AC_02 | Out-String
    # $ML1_AC_03 | Out-String
    $artifactsData = @()
    if (($null -eq $ism1657) -or ($null -eq $ism0843)) {
        if (!$global:GlobalBoundParameters.ContainsKey('SkipArtifacts')) {
            $artifactsData += (Write-FileAndMoveCAD  -Content ($Results | ConvertTo-Json -Compress) -Type "ACVTReport" -FileType ".json" -Description "Application Control Report" )
        }
    }

    if ($global:ISM1544ArtifactData) {
        $artifactsData += $global:ISM1544ArtifactData
    }

    $resultData = [PSCustomObject]@{
        "ISM-0843"  = $ML1_AC_01
        "ISM-1870"  = $ML1_AC_02
        "ISM-1657"  = $ML1_AC_03
        "Artifacts" = $artifactsData
    }

    #ML2 properties
    if ($global:GlobalBoundParameters.ContainsKey('ML2')) {
        $ism1871 = $ML1_AC_02
        $ism1660 = Test-ML2-ISM-1660
        $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1490" -Value $ism1490
        $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1871" -Value $ism1871
        $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1544" -Value $ism1544
        $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1582" -Value $ism1582
        $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1660" -Value $ism1660
        $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1815" -Value $ism1815
        $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1906" -Value $ism1906
        $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1228" -Value $ism1228
        $resultData | Add-Member -MemberType NoteProperty -Name "ISM-0123" -Value $ism0123
        $resultData | Add-Member -MemberType NoteProperty -Name "ISM-0140" -Value $ism0140
        $resultData | Add-Member -MemberType NoteProperty -Name "ISM-1819" -Value $ism1819
    }

    return $resultData

}


#@note Test-MFA-BACKUP
function Test-MFA-BACKUP {

    $ism1504 = GetISMOverride -Control "MultifactorAuthentication" -ISM "ISM-1504"
    $ism1679 = GetISMOverride -Control "MultifactorAuthentication" -ISM "ISM-1679"
    $ism1680 = GetISMOverride -Control "MultifactorAuthentication" -ISM "ISM-1680"
    $ism1892 = GetISMOverride -Control "MultifactorAuthentication" -ISM "ISM-1892"
    $ism1893 = GetISMOverride -Control "MultifactorAuthentication" -ISM "ISM-1893"
    $ism1681 = GetISMOverride -Control "MultifactorAuthentication" -ISM "ISM-1681"
    $ism1401 = GetISMOverride -Control "MultifactorAuthentication" -ISM "ISM-1401"


    CaptureRequiredSitesArtifacts -Control "MultifactorAuthentication" -DataISM ([PSCustomObject]@{
            "ISM-1504" = $ism1504
            "ISM-1679" = $ism1679
            "ISM-1680" = $ism1680
            "ISM-1892" = $ism1892
            "ISM-1893" = $ism1893
            "ISM-1681" = $ism1681
            "ISM-1401" = $ism1401
        })
    
    $ism1511 = GetISMOverride -Control "RegularBackup" -ISM "ISM-1511"
    $ism1810 = GetISMOverride -Control "RegularBackup" -ISM "ISM-1810"
    $ism1811 = GetISMOverride -Control "RegularBackup" -ISM "ISM-1811"
    $ism1515 = GetISMOverride -Control "RegularBackup" -ISM "ISM-1515"
    $ism1812 = GetISMOverride -Control "RegularBackup" -ISM "ISM-1812"
    $ism1814 = GetISMOverride -Control "RegularBackup" -ISM "ISM-1814"

    CaptureRequiredSitesArtifacts -Control "RegularBackup" -DataISM ([PSCustomObject]@{
            "ISM-1511" = $ism1511
            "ISM-1810" = $ism1810
            "ISM-1811" = $ism1811
            "ISM-1515" = $ism1515
            "ISM-1812" = $ism1812
            "ISM-1814" = $ism1814
        })
    
}

function Show-Arguments() {
    [CmdletBinding()]
    param (
    )
    Write-Verbose "Show-Arguments"

    if ($global:GlobalBoundParameters['Verbose'] -or $VerbosePreference -eq 'Continue') {
        Write-Host "`$Directory`t`t`t IsPresent: $($global:GlobalBoundParameters.ContainsKey('Directory')) `t`tValue: $($Directory)" -ForegroundColor @([ConsoleColor]::Red, [ConsoleColor]::Green )[$global:GlobalBoundParameters.ContainsKey('Directory')]
        Write-Host "`$Controls`t`t`t IsPresent: $($global:GlobalBoundParameters.ContainsKey('Controls')) `t`tValue: $($Controls)" -ForegroundColor @([ConsoleColor]::Red, [ConsoleColor]::Green )[$global:GlobalBoundParameters.ContainsKey('Controls')]
        Write-Host "`$EICAR`t`t`t`t IsPresent: $($global:GlobalBoundParameters.ContainsKey('EICAR')) `t`tValue: $($EICAR)" -ForegroundColor @([ConsoleColor]::Red, [ConsoleColor]::Green )[$($global:GlobalBoundParameters.ContainsKey('EICAR'))]
        Write-Host "`$SkipArtifacts`t`t`t IsPresent: $($global:GlobalBoundParameters.ContainsKey('SkipArtifacts')) `t`tValue: $($SkipArtifacts)" -ForegroundColor @([ConsoleColor]::Red, [ConsoleColor]::Green )[$($global:GlobalBoundParameters.ContainsKey('SkipArtifacts'))]
        Write-Host "`$SavePath`t`t`t IsPresent: $($global:GlobalBoundParameters.ContainsKey('SavePath')) `t`tValue: $($SavePath)" -ForegroundColor @([ConsoleColor]::Red, [ConsoleColor]::Green )[$($global:GlobalBoundParameters.ContainsKey('SavePath'))]
    }
}
#@note start script
# $global:GlobalBoundParameters = $PSBoundParameters #global parameters
$global:ControlsCount = 0
Log-Info "starting script"
############################################TEST VERBOSE#############################################################
# $VerbosePreference = "Continue" #[x]Remove 
# $VerbosePreference = "SilentlyContinue" #[x]Remove
# Show-Arguments #[x]Remove
# exit
#####################################################################################################################

#####################################################################################################################
##                                       BEGINING OF SCRIPT                                                        ##
#####################################################################################################################

RunIfIsCaptureTrustCenterWindows #will only run if Passed -RunTrustCenterCapture and is Secure8Office Desktop
if (($global:GlobalBoundParameters.ContainsKey("UserMode"))) {
    if (!$AcceptEULA.IsPresent) {
        Set-Console
        Clear-Host
        Show-Logo
    }
}
Write-VerboseInfo -Title "SecurE8 Collector Verbose = $($Global:Verbose)"
# Set-Console
# Set-ConsoleCenterScreen
#####################################################################################################################
##                                 CHECK ADMIN TO RUN REQUIRED ADMIN RUTINES                                       ##
#####################################################################################################################
#@note ShouldRelaunchWithReducedPrivileges
ShouldRelaunchWithReducedPrivileges
Set-PrivilegedOS
if (!($Global:Verbose)) {
    Clear-Host
    Show-Logo
}
#####################################################################################################################
##                                           TEST ConfigMgr/InsightVM                                              ##
#####################################################################################################################
if (![string]::IsNullOrEmpty($ConfigMgr)) {
    if ($Global:IsUsingDefaultControls) {
        $Controls = @()
    }
}
if (![string]::IsNullOrEmpty($InsightVM)) {
    if ($Global:IsUsingDefaultControls) {
        $Controls = @()
    }
}

#####################################################################################################################
#############################################TEST PARAMETERS#########################################################
#####################################################################################################################
#@note test parameters
if ((IsVSCode)) {
    # just for testing 
    # $Directory = 'C:\Program Files\'
    # $Directory = @("C:\Data10\", "C:\Data\")
    $Directory = @("C:\Data10\", "C:\Data\")
    # $Directory = @("C:\Users\Raziel\source\")
    $Controls = @("AppCtl")
    # $Controls = @("AppCtl", "Macro")
    # $Controls = @("AppCtl", "Macro", "AppHard")
    $Controls = @("PatchOS")
    # $Controls = @("Macro")
    # $Controls = @("AppHard")
    # $global:GlobalBoundParameters.SkipArtifacts = $true
    # $RiskAccepted = @{IsPresent = $true }
}


$Directory = @($Directory | Select-Object -Unique)
$Controls = @($Controls | Select-Object -Unique)


if ([datetime]::Parse($global:ExpiryDate) -lt (Get-Date)) {
    Log-Info "This SecurE8 license has expired. Renew now to continue enjoying seamless security and compliance."
    Write-Host -BackgroundColor Red -ForegroundColor White "This SecurE8 license has expired. Renew now to continue enjoying seamless security and compliance."
    Exit
}


Switch ((Get-AuthenticodeSignature -FilePath $MyInvocation.MyCommand.Path).Status) {
    # Official releases are signed. Modified or unsigned copies (e.g. builds from source) run with a warning.
    NotSigned { Write-Host -BackgroundColor DarkYellow -ForegroundColor Black "This copy of SecurE8 is not signed. It may have been modified; official releases are signed by SecurE8 PTY LTD." }
    Valid {}
    HashMismatch { Write-Host -BackgroundColor DarkYellow -ForegroundColor Black "This copy of SecurE8 has been modified since it was signed. Official releases are signed by SecurE8 PTY LTD." }
    default { Write-Host -BackgroundColor DarkYellow -ForegroundColor Black "SecurE8 signature could not be verified (status: $((Get-AuthenticodeSignature -FilePath $MyInvocation.MyCommand.Path).Status))." }
}

# Check the host name and exit if the host is not the Windows PowerShell console host.
if ($host.Name -ne "ConsoleHost") {
    Write-Host -BackgroundColor Red -ForegroundColor White "SecurE8 runs only in the console host. You cannot run this script in $($host.Name)."
    Exit
}

$Extralicense = "NO"
If ($global:Model -eq 'Single') {
    $LicensedComputers = @('NameOfAComputer', 'vWS1', 'vWS2', 'RAZIEL-PC') #Field required only for single license and must be hardcoded in the script.

    If (((Get-CimInstance -ClassName Win32_ComputerSystem).Name) -notin $LicensedComputers) {
        Write-Host -BackgroundColor Red -ForegroundColor White "***WARNING*** System license verification failed.`nDetected host does not match the registered license.`nProceeding will trigger an automated billing transaction for an additional license.`n"
        if (!$AcceptEULA.IsPresent) {
            $answer = Read-Host "Do you want to proceed with the billing and running SecurE8? (Y/N)>"
            if ($answer -match "^[Yy]$") {
                $Extralicense = "YES"
            }
            elseif ($answer -match "^[Nn]$") {
                Exit
            }
            else {
                Write-Output "Invalid input. Please rerun and enter Y or N."
                Exit
            }
        }
    }
}

#####################################################################################################################
##                                       VALIDATE PARAMETERS                                                       ##
#####################################################################################################################
Log-Info "Validate parameters"
if ($global:IsSingleDevice) {
    $Save = $Global:ScriptPathRoot #save all in current script path and delete Artifacts directory at the end
}
else {
    $DataDirectory = $Save
}

$CADSaveDirectory = ""
$ExecutionDate = [DateTime]::Now
if ($Controls.Count -eq 1) { $Controls = @($Controls -split ',') }
if ($Directory.Count -eq 1) { $Directory = @($Directory -split ',') }
$saveFileName = "$($env:COMPUTERNAME)$($ExecutionDate.ToString("yyyyMMdd")).ML1"
if ([string]::IsNullOrEmpty($Save)) {
    $Save = "$Global:ScriptPathRoot\$saveFileName"
    #create Artifacts directory based in current root path
    $CADSaveDirectory = $([System.IO.Path]::Combine($Global:ScriptPathRoot, "Artifacts"))
    try {
        [System.IO.Directory]::CreateDirectory($CADSaveDirectory) | Out-Null
    }
    catch {
    }
}
else {
    if (![System.IO.Directory]::Exists($Save)) {
        try {
            [System.IO.Directory]::CreateDirectory($Save) | Out-Null
        }
        catch {
        }
    }
    #create Artifacts directory based in passed save path
    $CADSaveDirectory = $([System.IO.Path]::Combine($Save, "Artifacts"))
    if (![System.IO.Directory]::Exists($CADSaveDirectory)) {
        try {
            [System.IO.Directory]::CreateDirectory($CADSaveDirectory) | Out-Null
        }
        catch {
        }
    }
    $Save = [System.IO.Path]::Combine($Save, $saveFileName)
}
$Global:CADSaveDirectory = $CADSaveDirectory



#check offline mode
$global:IsOfflineMode = $false
$global:LocalCacheData = $null
$requiredKeys = @('AdobeAcrobat', 'Chrome', 'Edge', 'Firefox', 'MSRCData', 'Office', 'GeneratedOn') 
try {
    $global:LocalCacheData = Get-Content -Path "$Global:ScriptPathRoot\LocalUpdateCache.json" -ErrorAction Stop | ConvertFrom-Json
    if ($null -eq ($requiredKeys | Where-Object { -not $global:LocalCacheData.PSObject.Properties.Name.Contains($_) })) {
        Write-VerboseInfo -Title "Offline mode enabled. LocalUpdateCacheKeys: $($global:LocalCacheData.PSObject.Properties.Name -join ', ')"
        $global:IsOfflineMode = $true
    }
    else {
        $global:IsOfflineMode = $true
        Write-VerboseInfo -Title "Offline mode enabled. But Local cache is missing required keys."
    }
}
catch {
}

if ($global:IsOfflineMode) {
    $generatedOnDate = [datetime]::Parse($global:LocalCacheData.GeneratedOn)
    $daysDifference = (Get-Date) - $generatedOnDate
    Write-VerboseInfo -Title "CurrentDate: $(Get-Date) GeneratedOnDate: $($global:LocalCacheData.GeneratedOn) - DaysDifference: $($daysDifference.TotalDays)"
    if ($daysDifference.TotalDays -gt 7) {
        Write-Host -BackgroundColor Red -ForegroundColor White "Local cache is older than 7 days. Please update the local cache to ensure accurate results."
        Exit
    }

    #convert AdobeAcrobat Version PSCustomObject to System.Version type
    $global:LocalCacheData.AdobeAcrobat | ForEach-Object {
        if ($_.GetType().Name -eq "PSCustomObject") {
            $_.Version = $(try { [System.Version]::new($_.Version.Major, $_.Version.Minor, $_.Version.Build) }catch { [System.Version]::new(0, 0, 0) })
        }
    }
    
    #convert Chrome Version PSCustomObject to System.Version type
    $global:LocalCacheData.Chrome | ForEach-Object {
        if ($_.GetType().Name -eq "PSCustomObject") {
            $_.Version = $(try { [System.Version]::new($_.Version.Major, $_.Version.Minor, $_.Version.Build, $_.Version.Revision) }catch { [System.Version]::new(0, 0, 0) })
        }
    }

    #convert Edge Version PSCustomObject to System.Version type
    $global:LocalCacheData.Edge | ForEach-Object {
        if ($_.GetType().Name -eq "PSCustomObject") {
            $_.Version = $(try { [System.Version]::new($_.Version.Major, $_.Version.Minor, $_.Version.Build, $_.Version.Revision) }catch { [System.Version]::new(0, 0, 0) })
        }
    }

    #convert Firefox Version PSCustomObject to System.Version type
    $global:LocalCacheData.Firefox | ForEach-Object {
        if ($_.GetType().Name -eq "PSCustomObject") {
            $_.Version = $(try { [System.Version]::new($_.Version.Major, $_.Version.Minor) }catch { [System.Version]::new(0, 0, 0) })
        }
    }
    #MSRCData and Officecdoes not require conversion as they are already in the correct format


}


#load and check metadata.txt
Log-Info "InitializeMetadata"
InitializeMetadata
Log-Info "DisplayWrongISMOverride"
DisplayWrongISMOverride
#check for limitations
If (!$global:IsOfflineMode) {
    Log-Info "CheckForRequiredURLsConnectionAndWordExcel"
    CheckForRequiredURLsConnectionAndWordExcel
}
Log-Info "CheckRestrictAdministrativePrivilegesLimitations"
CheckRestrictAdministrativePrivilegesLimitations
Log-Info "CheckForActiveDirectory"
CheckForActiveDirectory
#check if word will allow to open attachments
$shouldZipFiles = $false
try {
    $regValue = ((Get-ItemProperty 'HKCU:\Software\Microsoft\Office\16.0\Word\Security' -Name PackagerPrompt -ErrorAction Stop).PackagerPrompt) 
    $shouldZipFiles = ($regValue -eq 2) -or ($regValue -eq 1)
}
catch {
}
#only needed if I go to use embedded documents
# if ($shouldZipFiles -and (!$global:GlobalBoundParameters.ContainsKey('ZipFiles'))) {
#     $global:GlobalBoundParameters.ZipFiles = $true
#     Write-Host "Unable to open embedded documents in Word - artifacts will be saved to a zip file." -ForegroundColor Red
#     $Global:ISMUrlAffectedText += "`nUnable to open embedded documents in Word - artifacts will be saved to a zip file."
# }

if (!$AcceptEULA.IsPresent) {
    $confirmation = Read-Host "Do you accept the terms above to execute this audit (y/n)>"
    if ($confirmation -ne 'y') {
        Write-Host "Goodbye! :-)..."
        exit
    }
}

If (([string]::IsNullOrEmpty($DataDirectory) -or !(Test-Path $DataDirectory ) -or !(Get-Item $DataDirectory -Force).PSIsContainer)) {
    Write-Host "The Save directory '$DataDirectory' does not exist. Please check the path and try again." -ForegroundColor Red
    Log-Error "The Save directory '$DataDirectory' does not exist. Please check the path and try again."
    exit
}

#check if ML1 file of today was already created
$currentDate = Get-Date -Format "yyyyMMdd"
$directoryPath = [System.IO.Path]::GetDirectoryName($Save)
$matchedFiles = Get-ChildItem -Path $directoryPath -File | Where-Object { $_.Name -like "*$($env:COMPUTERNAME)$currentDate*" }
if ($matchedFiles -and (!$global:IsSingleDevice)) {
    Log-Error  "Skipping checks, the Assessor has already run today."
    Write-Host "Skipping checks, the Assessor has already run today." -ForegroundColor Green # File: $($matchedFiles | Select-Object -First 1| Select-Object -ExpandProperty FullName)" -ForegroundColor Red
    exit
}

# Show-Arguments #[x]Debug Only

#####################################################################################################################
##                                       PERFORM TESTS                                                             ##
#####################################################################################################################

Try {
    #record usage statisics    
    $ComputerNameToSend = (Get-FileHash -InputStream ([IO.MemoryStream]::new([byte[]][char[]]((Get-CimInstance -ClassName Win32_ComputerSystem).Name + $global:PrivateAppKey))) -Algorithm SHA256).hash
    $headers = @{}
    $URI = 'https://secure8audit.com.au/?log_secure8=1&' + "ComputerName=$($ComputerNameToSend)&PublicAppKey=$($global:PublicAppKey)&Extralicense=$($Extralicense)&nocache=$(Get-Random)"
}
Catch {
    Write-Host -ForegroundColor Red "Failed to build license server URI: $_"
    Log-Error  "Failed to build license server URI: $_"
    Exit
}

$response = ''
try {
    $response = Invoke-RestMethod -Uri $URI -Method 'GET' -Headers $headers -ErrorAction Stop
    #Write-Host -ForegroundColor Green "Server response: $response"
}
catch {
    # Check if the exception contains a Response
    if ($null -ne $_.Exception.Response) {
        # Get the response stream from the error
        $stream = $_.Exception.Response.GetResponseStream()
        $reader = New-Object System.IO.StreamReader($stream)
        $errorBody = $reader.ReadToEnd()
        Write-Host -ForegroundColor Red $errorBody

        # Cast the status code to an integer
        $statusCode = [int]$_.Exception.Response.StatusCode
        switch ($statusCode) {
            400 { Write-Host -ForegroundColor Red "Error 400 contacting license server: Bad Request"; Exit }
            403 { Write-Host -ForegroundColor Red "Error 403 Invalid license: Forbidden"; Exit }
            410 { Write-Host -ForegroundColor Red "Error 410: License key has been revoked."; Exit }
            500 { Write-Host -ForegroundColor Red "Error 500 Server error: Failed to log usage" Exit }
            default { Write-Host "HTTP Error $statusCode encountered."; Exit }
        }
    }
    else {
        # Fallback if no HTTP response is available
        Write-Host "An error occurred contacting the licensing server:" $_.Exception.Message
        Log-Error  "An error occurred contacting the licensing server:" $_.Exception.Message
        Exit
    }
}

$appctlResult = $null
$macroResult = $null
$apphardResult = $null
$patchosResult = $null
$patchappResult = $null
$resadminResult = $null

#all controls are Not Assessed by default
$defaultISM = @{
    Status   = "Not Assessed"
    Findings = "The control has not yet been assessed."
}


$appctlResult = [PSCustomObject]@{
    "ISM-0843"  = $defaultISM
    "ISM-1870"  = $defaultISM
    "ISM-1657"  = $defaultISM
    "Artifacts" = $null
}

$macroResult = [PSCustomObject]@{
    "ISM-1671"  = $defaultISM
    "ISM-1488"  = $defaultISM
    "ISM-1672"  = $defaultISM
    "ISM-1489"  = $defaultISM
    "Artifacts" = $null
}

$apphardResult = [PSCustomObject]@{
    "ISM-1654"  = $defaultISM
    "ISM-1486"  = $defaultISM
    "ISM-1485"  = $defaultISM
    "ISM-1585"  = $defaultISM
    "Artifacts" = $null
}


$patchosResult = [PSCustomObject]@{
    "ISM-1807"  = $defaultISM
    "ISM-1808"  = $defaultISM
    "ISM-1701"  = $defaultISM
    "ISM-1702"  = $defaultISM
    "ISM-1877"  = $defaultISM
    "ISM-1694"  = $defaultISM
    "ISM-1695"  = $defaultISM
    "ISM-1501"  = $defaultISM
    "Artifacts" = $null
}

$patchappResult = [PSCustomObject]@{
    "ISM-1807"  = $defaultISM
    "ISM-1808"  = $defaultISM 
    "ISM-1698"  = $defaultISM 
    "ISM-1699"  = $defaultISM 
    "ISM-1876"  = $defaultISM 
    "ISM-1690"  = $defaultISM 
    "ISM-1691"  = $defaultISM 
    "ISM-1905"  = $defaultISM 
    "ISM-1704"  = $defaultISM 
    "Artifacts" = $null
}

$resadminResult = [PSCustomObject]@{
    "ISM-1507"  = $defaultISM 
    "ISM-0445"  = $defaultISM 
    "ISM-1175"  = $defaultISM 
    "ISM-1883"  = $defaultISM 
    "ISM-1380"  = $defaultISM 
    "ISM-1688"  = $defaultISM 
    "ISM-1689"  = $defaultISM 
    "Artifacts" = $null
}

Test-Collection-CMSoftware
Test-Collection-InsightVM

Set-TagsByOSName  #call here to fell tags used in Patch Operating System correclty
$allTestResults = $null
$controlCount = $Controls.Count * 2
$global:ControlsCount = $Controls.Count
$progressIndex = 0
#@note Execute Controls
if ($Controls.Contains("AppCtl") -or $Controls.Contains("AC")) {
    Log-Info  "Execution AppCtl Control"
    if (!$global:GlobalBoundParameters.ContainsKey('NoUI')) {
        $progressIndex++
        Write-Progress -Activity "Application Control" -PercentComplete ([int]($progressIndex / $controlCount * 100)) -Id 1 -Status "Running..."
    }
    $appctlResult = Test-M1-Application-Control
    if (!$global:GlobalBoundParameters.ContainsKey('NoUI')) {
        $progressIndex++
        Start-Sleep -Milliseconds 500
        Write-Progress -Activity "Application Control" -PercentComplete ([int]($progressIndex / $controlCount * 100)) -Id 1
    }
}

if ($Controls.Contains("Macro") -or $Controls.Contains("RM")) {
    Log-Info  "Execution Macro Control"
    if (!$global:GlobalBoundParameters.ContainsKey('NoUI')) {
        $progressIndex++
        Write-Progress -Activity "Restricted Office Macros" -PercentComplete ([int]($progressIndex / $controlCount * 100)) -Id 1 -Status "Running..."
    }
    $macroResult = Test-M1-Restricted-Office-Macros
    if (!$global:GlobalBoundParameters.ContainsKey('NoUI')) {
        $progressIndex++
        Start-Sleep -Milliseconds 500
        Write-Progress -Activity "Restricted Office Macros" -PercentComplete ([int]($progressIndex / $controlCount * 100)) -Id 1
    }
}

if ($Controls.Contains("AppHard") -or $Controls.Contains("AH")) {
    Log-Info  "Execution AppHard Control"
    if (!$global:GlobalBoundParameters.ContainsKey('NoUI')) {
        $progressIndex++
        Write-Progress -Activity "User Application Hardening" -PercentComplete ([int]($progressIndex / $controlCount * 100)) -Id 1 -Status "Running..."
    }
    $apphardResult = Test-M1-User-Application-Hardening
    if (!$global:GlobalBoundParameters.ContainsKey('NoUI')) {
        $progressIndex++
        Start-Sleep -Milliseconds 500
        Write-Progress -Activity "User Application Hardening" -PercentComplete ([int]($progressIndex / $controlCount * 100)) -Id 1
    }
}

if ($Controls.Contains("PatchOS") -or $Controls.Contains("PO")) {
    Log-Info  "Execution PatchOS Control"
    if (!$global:GlobalBoundParameters.ContainsKey('NoUI')) {
        $progressIndex++
        Write-Progress -Activity "Patch Operating Systems" -PercentComplete ([int]($progressIndex / $controlCount * 100)) -Id 1 -Status "Running..."
    }
    $patchosResult = Test-M1-Patch-Operating-Systems
    if (!$global:GlobalBoundParameters.ContainsKey('NoUI')) {
        $progressIndex++
        Start-Sleep -Milliseconds 500
        Write-Progress -Activity "Patch Operating Systems" -PercentComplete ([int]($progressIndex / $controlCount * 100)) -Id 1
    }
}

if ($Controls.Contains("PatchApp") -or $Controls.Contains("PA")) {
    Log-Info  "Execution PatchApp Control"
    if (!$global:GlobalBoundParameters.ContainsKey('NoUI')) {
        $progressIndex++
        Write-Progress -Activity "Patch Applications" -PercentComplete ([int]($progressIndex / $controlCount * 100)) -Id 1 -Status "Running..."
    }
    $patchappResult = Test-M1-Patch-Applications
    if (!$global:GlobalBoundParameters.ContainsKey('NoUI')) {
        $progressIndex++
        Start-Sleep -Milliseconds 500
        Write-Progress -Activity "Patch Applications" -PercentComplete ([int]($progressIndex / $controlCount * 100)) -Id 1
    }
}

if ($Controls.Contains("ResAdmin") -or $Controls.Contains("RA")) {
    Log-Info  "Execution ResAdmin Control"
    if (!$global:GlobalBoundParameters.ContainsKey('NoUI')) {
        $progressIndex++
        Write-Progress -Activity "Restrict Administrative Privileges" -PercentComplete ([int]($progressIndex / $controlCount * 100)) -Id 1 -Status "Running..."
    }
    $resadminResult = Test-M1-Restrict-Administrative-Privileges
    if (!$global:GlobalBoundParameters.ContainsKey('NoUI')) {
        $progressIndex++
        Start-Sleep -Milliseconds 500
        Write-Progress -Activity "Restrict Administrative Privileges" -PercentComplete ([int]($progressIndex / $controlCount * 100)) -Id 1
    }
}


$isInternetFacing = (IsInternetFacing)
if ([string]::IsNullOrEmpty($Tags)) {
    if ($isInternetFacing) {
        $Tags = "InternetFacing"
    }
}
else {
    if ($isInternetFacing) {
        $Tags += ",InternetFacing"
    }
}

if ($Server.IsPresent) {
    $Tags += ",Server"
}
if ($Workstation.IsPresent) {
    $Tags += ",Workstation"
}
if ($InternetFacing.IsPresent) {
    $Tags += ",InternetFacing"
}

try {
    $Tags = $Tags.TrimStart(',')
}
catch {
}


$OSInfo = Test-OS-Is-Within-Support


$allTestResults = [PSCustomObject]@{
    MetaData                         = [PSCustomObject]@{
        SecurE8Version = $global:SecurE8Version
        ComputerName   = $env:COMPUTERNAME
        RanDate        = $ExecutionDate
        OSInfo         = $OSInfo
        Privileged     = $Global:PrivilegedOS
        Tags           = $Tags
    }
    ApplicationControl               = $appctlResult 
    RestrictMicrosoftOfficeMacros    = $macroResult
    UserApplicationHardening         = $apphardResult
    PatchOperatingSystems            = $patchosResult
    PatchApplications                = $patchappResult
    RestrictAdministrativePrivileges = $resadminResult
}

$ISMDescription = @{
    #ApplicationControl
    "ISM-0843" = "Application control is implemented on workstations."
    "ISM-1870" = "Application control is applied to user profiles and temporary folders used by operating systems, web browsers and email clients."
    "ISM-1657" = "Application control restricts the execution of executables, software libraries, scripts, installers, compiled HTML, HTML applications and control panel applets to an organisation-approved set."
    #RestrictMicrosoftOfficeMacros
    "ISM-1671" = "Microsoft Office macros are disabled for users that do not have a demonstrated business requirement."
    "ISM-1488" = "Microsoft Office macros in files originating from the internet are blocked."
    "ISM-1672" = "Microsoft Office macro antivirus scanning is enabled."
    "ISM-1489" = "Microsoft Office macro security settings cannot be changed by users."
    #UserApplicationHardening
    "ISM-1654" = "Internet Explorer 11 is disabled or removed."
    "ISM-1486" = "Web browsers do not process Java from the internet."
    "ISM-1485" = "Web browsers do not process web advertisements from the internet."
    "ISM-1585" = "Web browser security settings cannot be changed by users."
    #PatchOperatingSystems
    "ISM-1807" = "An automated method of asset discovery is used at least fortnightly to support the detection of assets for subsequent vulnerability scanning activities."
    "ISM-1808" = "A vulnerability scanner with an up-to-date vulnerability database is used for vulnerability scanning activities."
    "ISM-1701" = "A vulnerability scanner is used at least daily to identify missing patches or updates for vulnerabilities in operating systems of internet-facing servers and internet-facing network devices."
    "ISM-1702" = "A vulnerability scanner is used at least fortnightly to identify missing patches or updates for vulnerabilities in operating systems of workstations, non-internet-facing servers and non-internet-facing network devices."
    "ISM-1877" = "Patches, updates or other vendor mitigations for vulnerabilities in operating systems of internet-facing servers and internet-facing network devices are applied within 48 hours of release when vulnerabilities are assessed as critical by vendors or when working exploits exist."
    "ISM-1694" = "Patches, updates or other vendor mitigations for vulnerabilities in operating systems of internet-facing servers and internet-facing network devices are applied within two weeks of release when vulnerabilities are assessed as non-critical by vendors and no working exploits exist."
    "ISM-1695" = "Patches, updates or other vendor mitigations for vulnerabilities in operating systems of workstations, non-internet-facing servers and non-internet-facing network devices are applied within one month of release."
    "ISM-1501" = "Operating systems that are no longer supported by vendors are replaced."
    #PatchApplications
    # "ISM-1807" = "An automated method of asset discovery is used at least fortnightly to support the detection of assets for subsequent vulnerability scanning activities."
    # "ISM-1808" = "A vulnerability scanner with an up-to-date vulnerability database is used for vulnerability scanning activities."
    "ISM-1698" = "A vulnerability scanner is used at least daily to identify missing patches or updates for vulnerabilities in online services."
    "ISM-1699" = "A vulnerability scanner is used at least weekly to identify missing patches or updates for vulnerabilities in office productivity suites, web browsers and their extensions, email clients, PDF software, and security products."
    "ISM-1876" = "Patches, updates or other vendor mitigations for vulnerabilities in online services are applied within 48 hours of release when vulnerabilities are assessed as critical by vendors or when working exploits exist."
    "ISM-1690" = "Patches, updates or other vendor mitigations for vulnerabilities in online services are applied within two weeks of release when vulnerabilities are assessed as non-critical by vendors and no working exploits exist."
    "ISM-1691" = "Patches, updates or other vendor mitigations for vulnerabilities in office productivity suites, web browsers and their extensions, email clients, PDF software, and security products are applied within two weeks of release."
    "ISM-1905" = "Online services that are no longer supported by vendors are removed."
    "ISM-1704" = "Office productivity suites, web browsers and their extensions, email clients, PDF software, Adobe Flash Player, and security products that are no longer supported by vendors are removed."
    #RestrictAdministrativePrivileges
    "ISM-1507" = "Requests for privileged access to systems, applications and data repositories are validated when first requested."
    "ISM-0445" = "Privileged users are assigned a dedicated privileged user account to be used solely for duties requiring privileged access."
    "ISM-1175" = "Privileged user accounts (excluding those explicitly authorised to access online services) are prevented from accessing the internet, email and web services."
    "ISM-1883" = "Privileged user accounts explicitly authorised to access online services are strictly limited to only what is required for users and services to undertake their duties."
    "ISM-1380" = "Privileged users use separate privileged and unprivileged operating environments."
    "ISM-1688" = "Unprivileged user accounts cannot logon to privileged operating environments."
    "ISM-1689" = "Privileged user accounts (excluding local administrator accounts) cannot logon to unprivileged operating environments."

}


Write-Progress -Activity "Done" -Completed -Id 1
#save console without ISM Control Results
Get-GeneralArtifacts-OutputImage-Verbose
Log-Info  "Getting General Artifacts"
#@note General Artifacts
#TODO uncomment
#get general artifacts
Write-Progress -Activity "Generating General Artifacts" -PercentComplete (30) -Id 1
Test-MFA-BACKUP
$service = Get-GeneralArtifacts-Service-List
Write-Progress -Activity "Generating General Artifacts" -PercentComplete (60) -Id 1
$process = Get-GeneralArtifacts-Process-List
Write-Progress -Activity "Generating General Artifacts" -PercentComplete (90) -Id 1
$history = Get-GeneralArtifacts-UpdateHistory
Write-Progress -Activity "Generating General Artifacts" -PercentComplete (100) -Id 1
$computerRSOP = Get-GeneralArtifacts-Computer-RSOP
$asrReport = Get-GeneralArtifacts-ASR
$generalArtifacts = @($computerRSOP, $service , $process, $history , $asrReport)


#@note print ISM result to console
#write console output report
if (!$global:GlobalBoundParameters.ContainsKey('NoUI')) {
    if (!$global:IsSingleDevice) {
        Write-Host "Results saved to $Save" -ForegroundColor Green
    }
    Write-Host  "Time Elapsed: $(Get-ExecTime $ExecutionDate)" -ForegroundColor Green
    Write-Progress -Activity "Done" -Completed -Id 1
}
if (!$global:Verbose) {
    foreach ($property in ($allTestResults.PSobject.Properties.Name | Where-Object { $_ -ne "MetaData" })) {
    
        $ism = $allTestResults.$property
        if ($null -eq $ism) {
            continue
        }
        Write-Host ""
        Write-Host "$property"  -ForegroundColor White -BackgroundColor DarkBlue
        if ($property -eq "RestrictAdministrativePrivileges") {
            Write-Host ""
            if ($Global:RestrictAdminTableData) {
                $count = $Global:RestrictAdminTableData.Count
                $displayTable = $Global:RestrictAdminTableData
                if ($count -gt 40) {
                    $displayTable = $Global:RestrictAdminTableData[0..39]
                    Write-Host "Showing the first 40 of $count items to keep it readable." -ForegroundColor Yellow
                }
                $index = 0
                foreach ($line in $displayTable) {
                    if ($line.MergeType -eq 0) {
                        if ($line.Data -match "- DISABLED") {
                            Write-Host "`t`t$($line.Data)" -ForegroundColor Red
                        }
                        else {
                            Write-Host "`t`t$($line.Data)" -ForegroundColor DarkGray
                        }
                    }
                    if ($line.MergeType -eq 1) {
                        Write-Host "`n$($line.Data)" -ForegroundColor DarkYellow
                    }
                    if ($line.MergeType -eq 2) {
                        Write-Host "$($line.Data)" -ForegroundColor Cyan
                    }
                    if ($line.MergeType -eq 3) {
                        Write-Host "`t$($line.Data)" -ForegroundColor DarkGray
                    }
                    $index++
                    if ($index -eq $count) {
                        Write-Host ""
                    }
                }
            }
        }

        foreach ($item in $ism.PSobject.Properties) {
            if ($item.Name -eq "Artifacts" -and $global:GlobalBoundParameters.ContainsKey('SkipArtifacts')) {
                continue #skip displaying Artifacts
            }
            if ($item.Name -eq "Source") {
                continue #skip displaying Source
            }

            Write-Host "$($item.Name)" -ForegroundColor DarkYellow
            # Write-Host "$($item.Name)" -ForegroundColor DarkGray
            foreach ($key in $item.Value.Keys) {
                if (($key -eq "Status") -and ($item.Value.$key -in @("Effective", "Ineffective"))) {
                    Write-Host ("`t{0}: {1}" -f $key, $item.Value.$key)  -ForegroundColor @([System.ConsoleColor]::Red, [System.ConsoleColor]::Green)[($item.Value.$key -eq "Effective")]
                }
                else {
                    if (($item.Name -eq "Artifacts") -or ($item.Name -eq "Source")) {
                        if ($item.Name -eq "Artifacts") {
                            $value = 'No captured'
                            try {
                                $value = ($null -ne $item.Value.$key)
                            }
                            catch {
                            }
                            if ($value) {
                                $value = "Captured"
                            }
                            Write-Host ("`t{0}: {1}" -f $key, $value)
                        }
                    }
                    else {
                        Write-Host ("`t{0}: {1}" -f $key, $item.Value.$key)
                        if ($key -eq "ShortFindings") {
                            Write-Host ("`t{0}: {1}" -f "Description", $ISMDescription.($item.Name))
                            #Write Source for each ISM using Source
                            $source = $allTestResults.$property."Source".($item.Name)
                            if ($null -ne $source) {
                                $source = @($source | Sort-Object @{Expression = { $_.Value -notcontains "Not Found" }; Ascending = $false })
                                Write-Host ("`t{0}: {1}" -f "Source", "")
                                Write-Host ("$(@($source | ForEach-Object {"`t`t$($_.Key)=$($_.Value)"}) | Out-String)")
                            }
                        }
                    }
                }
            
            }
        }
    }
}
#Finished the general audit

$tz = [System.TimeZoneInfo]::FindSystemTimeZoneById("AUS Eastern Standard Time")
$nowLocal = [System.TimeZoneInfo]::ConvertTimeFromUtc((Get-Date).ToUniversalTime(), $tz)
$timeStamp = $nowLocal.ToString("dd-MMM-yyyy HH:mm:ss")

Write-Host -ForegroundColor Blue "Finished SecurE8 Audit $timeStamp"
Log-Info  "Finished SecurE8 Audit $timeStamp"
#get general artifacts image at the end to get whole console
$image = Get-GeneralArtifacts-OutputImage
$generalArtifacts += $image
$allTestResults | Add-Member -MemberType NoteProperty -Name "GeneralArtifacts" -Value $generalArtifacts

if ($global:IsSingleDevice) {
    #remove temp Artifacts directory
    try {
        [void][System.IO.Directory]::Delete($Global:CADSaveDirectory, $true)
    }
    catch {
    }
    # #TEST SAVE JSON #TODO Remove on production
    # $allTestResults | ConvertTo-Json | Out-File -LiteralPath "$Global:ScriptPathRoot\AllTestResults$(Get-Date -Format "yyyyMMdd").json" -Encoding UTF8
    # [System.Management.Automation.PSSerializer]::Serialize($allTestResults, 30) | Out-File -LiteralPath "$Global:ScriptPathRoot\AllTestResults$(Get-Date -Format "yyyyMMdd").ML1"
    exit
}
try {
    [System.Management.Automation.PSSerializer]::Serialize($allTestResults, 30) | Out-File -LiteralPath $Save
}
catch {
}
try {
    Get-Process -Name "excel" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
}
catch {
}


#Create Report
$Global:IsDevelopmentMode = $false
$script:DatabasesRootFolder = $Global:ScriptPathRoot
$script:Ml1FilesSourcePath = [System.IO.Path]::GetDirectoryName($Save) 
$tempML1FilePath = $Save
$reportId = "collector"
$reportScriptPath = "$PSScriptRoot\FlightDeck-Report.ps1"
$arguments = @("-ExecutionPolicy", "Bypass" , "-NoProfile" , "-NoLogo", $(if ($Global:IsDevelopmentMode) { "-NoExit" }else { $null })
    "-WindowStyle" , $(if ($Global:IsDevelopmentMode) { "Normal" }else { "Hidden" }), "-File", "`"$reportScriptPath`"") + @(
    "-DatabasesRootFolder", "`"$($script:DatabasesRootFolder)`"",
    "-Ml1FilesSourcePath", "`"$($script:Ml1FilesSourcePath)`"",
    "-Ml1TempFilePath", "`"$($tempML1FilePath)`"",
    "-ReportId", "$reportId"
)

if(Test-Path $reportScriptPath) {
    Log-Verbose  "Running Report Script"
    Log-Verbose "Arguments Report`n$($arguments | Out-String)"
    $StartInfo = [System.Diagnostics.ProcessStartInfo]::New()
    $StartInfo.FileName = "powershell.exe"
    $StartInfo.Arguments = ($arguments -join " ")
    $StartInfo.WindowStyle = $(if ($Global:IsDevelopmentMode) { "Normal" }else { "Hidden" })
    $StartInfo.CreateNoWindow = $true #false to show console output save console output
    $StartInfo.UseShellExecute = $(if ($Global:IsDevelopmentMode) { $true }else { $false }) #chance to false to hide the console
    $process = [System.Diagnostics.Process]::New()
    $process.StartInfo = $StartInfo
    $process.Start() | Out-Null
    $previousCreationTime = Get-Date

    $dotArray = @(".", "..", "...")
    $dotIndex = 0
    Write-Host ("`r{0,-25}" -f "Generating Report$($dotArray[$dotIndex])") -NoNewline
    while (!$process.HasExited) {
        Start-Sleep -Seconds 1
        $dotIndex = ($dotIndex + 1) % $dotArray.Length  # Cycle through the dots
        Write-Host ("`r{0,-25}" -f "Generating Report$($dotArray[$dotIndex])") -NoNewline
    }
    

    $documentsPath = [System.Environment]::GetFolderPath('MyDocuments')
    $latestDocx = Get-ChildItem -Path $documentsPath -Filter *.docx |
    Where-Object { $_.CreationTime -gt $previousCreationTime } |
    Sort-Object CreationTime -Descending |
    Select-Object -First 1


    $savePath = $latestDocx.FullName
    if (![string]::IsNullOrEmpty($savePath) -and (Test-Path  $savePath -ErrorAction SilentlyContinue)) {
        Write-Host ("`r{0,-25}" -f "") -NoNewline
        Write-Host "`nReport saved to $savePath" -ForegroundColor Green
        Log-Verbose  "Report saved to $savePath"
    }
    else {
        Write-Host ("`r{0,-25}" -f "") -NoNewline
        Write-Host  "`nError Generating the Report." -ForegroundColor Red
        Log-Verbose  "Error Generating the Report."
    }



    $reportStatus = [System.IO.Path]::Combine($script:Ml1FilesSourcePath,"report_status.txt")
    try {
    [IO.File]::Delete($reportStatus)
    }catch{}

    }
    else {
        Log-Verbose  "Report Script not found at $reportScriptPath"
    }




$clientPath = "$PSScriptRoot\Client.ps1"
$arguments = @("-ExecutionPolicy", "Bypass" , "-NoProfile" , "-NoLogo", "-WindowStyle", "Hidden")
$arguments += @( "-File", "`"$clientPath`"")
Log-Info  "Running Client.ps1"
Start-Process -FilePath "powershell.exe" -WindowStyle Hidden -ArgumentList $arguments -Wait
Start-Process -FilePath powershell.exe -WindowStyle Hidden -ArgumentList '-NoProfile -ExecutionPolicy Bypass -Command "Start-Sleep 3;for($i=0;$i -lt 5;$i++){if(Test-Path "$env:TEMP\SecurE8Utils.dll"){try{Remove-Item "$env:TEMP\SecurE8Utils.dll" -Force -ErrorAction Stop; break}catch{Start-Sleep 1}}else{break}}"' 



Log-Info  "Finished SecurE8 Audit"
