#
# EducateITServerInformation.ps1
# ===========================================================================
# (c)2026 by EducateIT GmbH. http://educateit.ch/ info@educateit.ch
# Version 1.5
#
# Get the Versions from the executables
# History:
#   V1.0 - 18.11.2019 - M.Trojahn - Initial creation
#	V1.1 - 07.11.2021 - M.Trojahn - renamed from EducateITServerVersions.ps1 to EducateITServerInformation.ps1
#   								add Get-EitServerServiceInfo
#
#	V1.2 - 12.12.2023 - M.Trojahn - only use remoting if it is required in function Get-EitServerServiceInfo
#	V1.3 - 18.03.2026 - M.Trojahn - Replace New-TemporaryFile by Get-Item ([System.IO.Path]::GetTempFilename()) for PS7 compatibility
#   V1.4 - 27.11.2026 - M.Trojahn - Support license JSON with or without a Raptor version banner in function Get-EitServerServiceInfo
#   V1.5 - 22.12.2026 - M.Trojahn - Handle unsupported license arguments in function Get-EitServerServiceInfo
# ===========================================================================


		
function Get-EitRaptorServerVersion {
	param([string]$ComputerName=$env:ComputerName)
	$ExePath = "C:\Program Files\EducateIT\RaptorServer\RaptorServer.exe"
	$Version = Invoke-Command -ComputerName $ComputerName -ScriptBlock {
		if (Test-Path $args[0]) {
			(Get-Item -Path  $args[0]).VersionInfo
		}
		else {
			"0"
		}
	} -ArgumentList $ExePath
	return ([pscustomobject]@{ComputerName=$ComputerName;Version=$Version.ProductVersion})
}


		
function Get-EitAssistantServerVersion {
	param([string]$ComputerName=$env:ComputerName)
	$ExePath = "C:\Program Files\EducateIT\AssistantServer\AssistantServer.exe"
	$Version = Invoke-Command -ComputerName $ComputerName -ScriptBlock {
		if (Test-Path $args[0]) {
			(Get-Item -Path  $args[0]).VersionInfo
		}
		else {
			"0"
		}
	} -ArgumentList $ExePath
	return ([pscustomobject]@{ComputerName=$ComputerName;Version=$Version.ProductVersion})
}


	
function Get-EitActionsServerVersion {
	param([string]$ComputerName=$env:ComputerName)
	$ExePath = "C:\Program Files\EducateIT\ActionsServer\ActionsServer.exe"
	$Version = Invoke-Command -ComputerName $ComputerName -ScriptBlock {
		if (Test-Path $args[0]) {
			(Get-Item -Path  $args[0]).VersionInfo
		}
		else {
			"0"
		}
	} -ArgumentList $ExePath
	return ([pscustomobject]@{ComputerName=$ComputerName;Version=$Version.ProductVersion})
}


function Get-EitProcessMonitorCollectorVersion {
	param([string]$ComputerName=$env:ComputerName)
	$ExePath = "C:\Program Files\EducateIT\ProcessMonitorCollector\ProcessMonitorCollector.exe"
	$Version = Invoke-Command -ComputerName $ComputerName -ScriptBlock {
		if (Test-Path $args[0]) {
			(Get-Item -Path  $args[0]).VersionInfo
		}
		else {
			"0"
		}
	} -ArgumentList $ExePath
	return ([pscustomobject]@{ComputerName=$ComputerName;Version=$Version.ProductVersion})
}


function Get-EitPowerShellServiceVersion {
	param([string]$ComputerName=$env:ComputerName)
	$ExePath = "C:\Program Files (x86)\EducateIT\PowerShellService\PowerShellService.exe"
	$Version = Invoke-Command -ComputerName $ComputerName -ScriptBlock {
		if (Test-Path $args[0]) {
			(Get-Item -Path  $args[0]).VersionInfo
		}
		else {
			"0"
		}
	} -ArgumentList $ExePath
	return ([pscustomobject]@{ComputerName=$ComputerName;Version=$Version.ProductVersion})
}



function Get-EitStatisticServerVersion {
	param([string]$ComputerName=$env:ComputerName)
	$ExePath = "C:\Program Files\EducateIT\StatisticServer\StatisticServer.exe"
	$Version = Invoke-Command -ComputerName $ComputerName -ScriptBlock {
		if (Test-Path $args[0]) {
			(Get-Item -Path  $args[0]).VersionInfo
		}
		else {
			"0"
		}
	} -ArgumentList $ExePath
	return ([pscustomobject]@{ComputerName=$ComputerName;Version=$Version.ProductVersion})
}


function Get-EitSessionMonitorVersion {
	param([string]$ComputerName=$env:ComputerName)
	$ExePath = "C:\Program Files\EducateIT\SessionMonitor\SessionMonitor.exe"
	$Version = Invoke-Command -ComputerName $ComputerName -ScriptBlock {
		if (Test-Path $args[0]) {
			(Get-Item -Path  $args[0]).VersionInfo
		}
		else {
			"0"
		}
	} -ArgumentList $ExePath
	return ([pscustomobject]@{ComputerName=$ComputerName;Version=$Version.ProductVersion})
}

function Get-EitDirectoryScannerServiceVersion {
	param([string]$ComputerName=$env:ComputerName)
	$ExePath = "C:\Program Files\EducateIT\DirectoryScannerService\DirectoryScannerService.exe"
	$Version = Invoke-Command -ComputerName $ComputerName -ScriptBlock {
		if (Test-Path $args[0]) {
			(Get-Item -Path  $args[0]).VersionInfo
		}
		else {
			"0"
		}
	} -ArgumentList $ExePath
	return ([pscustomobject]@{ComputerName=$ComputerName;Version=$Version.ProductVersion})
}


function Get-EitServerServiceInfo
{
    <#
    .SYNOPSIS
        Gets version and license information for an EducateIT Server Service.

    .PARAMETER ComputerName
        The computer on which the service executable is installed. Defaults to the local computer.

    .PARAMETER Name
        The name of the service as it should appear in the report.

    .PARAMETER ServerExePath
        The path to the server executable on the target computer.

    .EXAMPLE
        Get-EitServerServiceInfo -Name "RaptorServer" -ServerExePath "C:\Program Files\EducateIT\Raptor\Raptor.exe"

    .OUTPUTS
        System.Management.Automation.PSCustomObject

    .NOTES
        Copyright: (c)2026 by EducateIT GmbH - http://educateit.ch - info@educateit.ch
        Version: 1.5

        History:
            V1.0 - 07.11.2021 - M.Trojahn - Initial creation
            V1.1 - 17.11.2021 - M.Trojahn - Add Name parameter, required for reporting
            V1.2 - 12.12.2023 - M.Trojahn - Only use remoting if it is required
            V1.3 - 18.03.2026 - M.Trojahn - Replace New-TemporaryFile for PS7 compatibility
            V1.4 - 27.11.2026 - M.Trojahn - Support license JSON with or without a Raptor version banner
            V1.5 - 22.12.2026 - M.Trojahn - Handle unsupported license arguments
    #>
    param(
        [string]$ComputerName = $env:ComputerName,
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][string]$ServerExePath
    )

    $getServerInfo =
    {
        param(
            [string]$Name,
            [string]$ServerExePath
        )

        function Get-LicenseOutput
        {
            param(
                [string]$ExecutablePath,
                [string]$Argument
            )

            $outputPath = $null
            $errorPath = $null
            try
            {
                $outputPath = [System.IO.Path]::GetTempFileName()
                $errorPath = [System.IO.Path]::GetTempFileName()
                Start-Process -FilePath $ExecutablePath -ArgumentList $Argument -RedirectStandardOutput $outputPath -RedirectStandardError $errorPath -Wait -ErrorAction Stop
                $stdout = Get-Content -LiteralPath $outputPath -Raw -ErrorAction Stop
                $stderr = Get-Content -LiteralPath $errorPath -Raw -ErrorAction Stop
                $unsupported = 'unknown command line argument "' + $Argument + '"'
                if ($stdout -like "*$unsupported*" -or $stderr -like "*$unsupported*")
                {
                    Write-Verbose "$Name does not support $Argument."
                    return [pscustomobject]@{ Supported = $false; Text = $null }
                }
                if (-not [string]::IsNullOrWhiteSpace($stderr))
                {
                    Write-Warning $stderr.Trim()
                }
                return [pscustomobject]@{ Supported = $true; Text = $stdout }
            }
            catch
            {
                Write-Error -ErrorRecord $_
            }
            finally
            {
                if ($errorPath)
                {
                    Remove-Item -LiteralPath $errorPath -ErrorAction SilentlyContinue
                }
                if ($outputPath)
                {
                    Remove-Item -LiteralPath $outputPath -ErrorAction SilentlyContinue
                }
            }
        }

        $serverInfo = [pscustomobject]@{
            ComputerName   = $env:ComputerName
            Name           = $Name
            ProductName    = ''
            ProductVersion = ''
            LicensedTo     = ''
            ValidLicense   = ''
            Status         = ''
            IsTrial        = ''
            ExpiresInDays  = ''
        }

        if (-not (Test-Path -LiteralPath $ServerExePath -PathType Leaf))
        {
            return $serverInfo
        }

        $versionInfo = (Get-Item -LiteralPath $ServerExePath).VersionInfo
        $serverInfo.ProductName = $versionInfo.ProductName
        $serverInfo.ProductVersion = $versionInfo.ProductVersion
        $serverInfo.LicensedTo = 'n/a'
        $serverInfo.ValidLicense = 'n/a'
        $serverInfo.Status = 'n/a'
        $serverInfo.IsTrial = 'n/a'
        $serverInfo.ExpiresInDays = 'n/a'

        $licenseText = Get-LicenseOutput -ExecutablePath $ServerExePath -Argument '--license-status'
        if ($licenseText -and -not $licenseText.Supported)
        {
            return $serverInfo
        }
        $licensee = [regex]::Match("$($licenseText.Text)", '(?im)^[ \t]*Licensed to:[ \t]*([^\r\n]*)')
        if ($licensee.Success -and $licensee.Groups[1].Value.Trim())
        {
            $serverInfo.LicensedTo = $licensee.Groups[1].Value.Trim()
        }

        $licenseOutput = Get-LicenseOutput -ExecutablePath $ServerExePath -Argument '--license-status-json'
        if ([string]::IsNullOrWhiteSpace($licenseOutput.Text))
        {
            return $serverInfo
        }

        # The JSON object starts on its own line, with an optional banner above it.
        $jsonMatch = [regex]::Match([string]$licenseOutput.Text, '(?ms)^[ \t]*(\{.*)\z')
        if ($jsonMatch.Success)
        {
            try
            {
                $licenseData = ConvertFrom-Json -InputObject $jsonMatch.Groups[1].Value -ErrorAction Stop
                $serverInfo.ValidLicense = $licenseData.valid_license
                $serverInfo.Status = $licenseData.status
                $serverInfo.IsTrial = $licenseData.is_trial
                $serverInfo.ExpiresInDays = $licenseData.expires_in_days
            }
            catch
            {
                Write-Verbose 'Could not parse license status JSON.'
            }
        }

        $serverInfo
    }

    if ($ComputerName -eq $env:ComputerName)
    {
        return (& $getServerInfo $Name $ServerExePath)
    }

    $remoteInfo = Invoke-Command -ComputerName $ComputerName -ScriptBlock $getServerInfo -ArgumentList $Name, $ServerExePath

    # Return the same report fields for local and remote calls.
    [pscustomobject]@{
        ComputerName   = $remoteInfo.ComputerName
        Name           = $remoteInfo.Name
        ProductName    = $remoteInfo.ProductName
        ProductVersion = $remoteInfo.ProductVersion
        LicensedTo     = $remoteInfo.LicensedTo
        ValidLicense   = $remoteInfo.ValidLicense
        Status         = $remoteInfo.Status
        IsTrial        = $remoteInfo.IsTrial
        ExpiresInDays  = $remoteInfo.ExpiresInDays
    }
}
