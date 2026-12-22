# ===========================================================================
# EducateITServerInformation.Tests.ps1
# ===========================================================================
# (c)2026 by EducateIT GmbH. http://educateit.ch/ info@educateit.ch
# Version 1.0
#
# Pester tests for EducateITServerInformation.Tests.ps1
#
# History:
#   V1.0 - 30.11.2026 - M.Trojahn - Initial creation
#									 
#
#
# ===========================================================================
# Requires -Module Pester -Version 5.5.5

# Run with: -Path .\LogFunctions.Tests.ps1 -Output Detailed




# Requires Pester 5.5.5 or later. Run through Invoke-Pester.
param(
    [string]$SourcePath
)

Describe 'Get-EitServerServiceInfo' {
    BeforeAll {
        $script:OriginalComputerName = $env:ComputerName
        if (-not $SourcePath) {
            $SourcePath = Join-Path (Split-Path -Parent $PSScriptRoot) 'public/EducateITServerInformation.ps1'
            if (-not (Test-Path -LiteralPath $SourcePath -PathType Leaf)) {
                $SourcePath = '/Users/mike/Downloads/3.0.7.0/public/EducateITServerInformation.ps1'
            }
        }
        if (-not (Test-Path -LiteralPath $SourcePath -PathType Leaf)) {
            throw "Cannot find the source script at '$SourcePath'. Pass SourcePath via New-PesterContainer."
        }
        . $SourcePath

        $env:ComputerName = 'EIT-LOCAL'
        $script:ExecutablePath = Join-Path $TestDrive 'Raptor Server.exe'
        [System.IO.File]::WriteAllText($script:ExecutablePath, '')

        $reportFields = 'ComputerName', 'Name', 'ProductName', 'ProductVersion',
            'LicensedTo', 'ValidLicense', 'Status', 'IsTrial', 'ExpiresInDays'
    }

    AfterAll {
        $env:ComputerName = $script:OriginalComputerName
    }

    BeforeEach {
        $script:OutputPaths = [System.Collections.Generic.List[string]]::new()
        $script:LicenseText = "License status`r`n  LICENSED TO:  Example AG  `r`nMore details"
        $script:LicenseJson = ''
        $script:LicenseError = ''

        Mock Invoke-Command { throw 'Unexpected remoting call' }

        Mock Get-Item {
            [pscustomobject]@{
                VersionInfo = [pscustomobject]@{
                    ProductName    = 'Raptor Server'
                    ProductVersion = '3.0.7.0'
                }
            }
        } -ParameterFilter { $LiteralPath -eq $script:ExecutablePath }

        Mock Start-Process {
            $script:OutputPaths.Add($RedirectStandardOutput)
            $script:OutputPaths.Add($RedirectStandardError)
            switch ($ArgumentList -join ' ') {
                '--license-status' {
                    [System.IO.File]::WriteAllText($RedirectStandardError, $script:LicenseError)
                    [System.IO.File]::WriteAllText($RedirectStandardOutput, $script:LicenseText)
                }
                '--license-status-json' {
                    [System.IO.File]::WriteAllText($RedirectStandardOutput, $script:LicenseJson)
                }
                default { throw "Unexpected process arguments: $ArgumentList" }
            }
        }
    }

    AfterEach {
        foreach ($path in $script:OutputPaths) {
            [System.IO.File]::Delete($path)
        }
    }

    It 'skips JSON when the license argument is rejected on <Stream>' -TestCases @(
        @{ Stream = 'stdout' }
        @{ Stream = 'stderr' }
    ) {
        param($Stream)
        $message = 'You added an unknown command line argument "--license-status". @ In command line arguments at argument number 2'
        $script:LicenseText = ''
        if ($Stream -eq 'stderr') { $script:LicenseError = $message }
        else { $script:LicenseText = $message }

        $result = Get-EitServerServiceInfo -Name 'Statistic Server' -ServerExePath $script:ExecutablePath -WarningAction Stop

        $result.ProductVersion | Should -Be '3.0.7.0'
        foreach ($field in $reportFields[4..8]) {
            $result.$field | Should -Be 'n/a'
        }
        Should -Invoke Start-Process -Exactly -Times 1
        Should -Invoke Start-Process -Exactly -Times 0 -ParameterFilter { $ArgumentList -contains '--license-status-json' }
    }

    It 'returns an empty report when the executable is missing' {
        $missingPath = Join-Path $TestDrive 'missing.exe'
        $result = Get-EitServerServiceInfo -Name 'Raptor' -ServerExePath $missingPath

        ($result.PSObject.Properties.Name -join ',') | Should -Be ($reportFields -join ',')
        $result.ComputerName | Should -Be 'EIT-LOCAL'
        $result.Name | Should -Be 'Raptor'
        foreach ($field in $reportFields[2..8]) {
            $result.$field | Should -BeExactly ''
        }
        Should -Invoke Start-Process -Exactly -Times 0
        Should -Invoke Invoke-Command -Exactly -Times 0
    }

    It 'reads product and license information locally and deletes all redirected files' {
        $script:LicenseJson = '{"valid_license":true,"status":"active","is_trial":false,"expires_in_days":42}'

        $result = Get-EitServerServiceInfo -Name 'Raptor' -ServerExePath $script:ExecutablePath

        ($result.PSObject.Properties.Name -join ',') | Should -Be ($reportFields -join ',')
        $result.ComputerName | Should -Be 'EIT-LOCAL'
        $result.Name | Should -Be 'Raptor'
        $result.ProductName | Should -Be 'Raptor Server'
        $result.ProductVersion | Should -Be '3.0.7.0'
        $result.LicensedTo | Should -Be 'Example AG'
        $result.ValidLicense | Should -BeOfType ([bool])
        $result.ValidLicense | Should -BeTrue
        $result.Status | Should -Be 'active'
        $result.IsTrial | Should -BeOfType ([bool])
        $result.IsTrial | Should -BeFalse
        $result.ExpiresInDays | Should -Be 42

        Should -Invoke Invoke-Command -Exactly -Times 0
        Should -Invoke Start-Process -Exactly -Times 1 -ParameterFilter {
            $FilePath -eq $script:ExecutablePath -and $Wait -and
                ($ArgumentList -join ' ') -eq '--license-status'
        }
        Should -Invoke Start-Process -Exactly -Times 1 -ParameterFilter {
            $FilePath -eq $script:ExecutablePath -and $Wait -and
                ($ArgumentList -join ' ') -eq '--license-status-json'
        }
        $script:OutputPaths.Count | Should -Be 4
        foreach ($path in $script:OutputPaths) {
            Test-Path -LiteralPath $path | Should -BeFalse
        }
    }

    It 'reads multiline JSON after a Raptor banner and preserves false and zero' {
        $script:LicenseJson = @'
Raptor Server 3.0.7.0

  {
    "valid_license": false,
    "status": "expired",
    "is_trial": true,
    "expires_in_days": 0
  }
'@

        $result = Get-EitServerServiceInfo -ComputerName 'eit-local' -Name 'Raptor' -ServerExePath $script:ExecutablePath

        $result.ValidLicense | Should -BeOfType ([bool])
        $result.ValidLicense | Should -BeFalse
        $result.Status | Should -Be 'expired'
        $result.IsTrial | Should -BeTrue
        $result.ExpiresInDays | Should -Be 0
        Should -Invoke Invoke-Command -Exactly -Times 0
    }

    It 'keeps the licensee and reports n/a for <Case>' -TestCases @(
        @{ Case = 'malformed JSON'; Output = '{"valid_license":' }
        @{ Case = 'output without JSON'; Output = 'License status is unavailable' }
        @{ Case = 'empty output'; Output = '' }
    ) {
        param($Case, $Output)

        $script:LicenseJson = $Output
        $result = Get-EitServerServiceInfo -Name 'Raptor' -ServerExePath $script:ExecutablePath

        $result.LicensedTo | Should -Be 'Example AG'
        foreach ($field in $reportFields[5..8]) {
            $result.$field | Should -Be 'n/a'
        }
    }

    It 'reports n/a for an empty licensee and still reads the JSON status' {
        $script:LicenseText = "Licensed to:   `r`nMore details"
        $script:LicenseJson = '{"valid_license":true,"status":"active","is_trial":false,"expires_in_days":42}'

        $result = Get-EitServerServiceInfo -Name 'Raptor' -ServerExePath $script:ExecutablePath

        $result.LicensedTo | Should -Be 'n/a'
        $result.Status | Should -Be 'active'
    }

    It 'passes the name and path to the remote computer and returns the nine report fields' {
        $remotePath = 'C:\Program Files\EducateIT\Raptor Server.exe'
        $expected = [ordered]@{
            ComputerName   = 'EIT-REMOTE'
            Name           = 'Raptor'
            ProductName    = 'Remote Raptor Server'
            ProductVersion = '3.0.7.0'
            LicensedTo     = 'Remote Example AG'
            ValidLicense   = $true
            Status         = 'active'
            IsTrial        = $false
            ExpiresInDays  = 21
        }

        Mock Invoke-Command {
            $response = [pscustomobject]$expected
            $response | Add-Member -NotePropertyName PSComputerName -NotePropertyValue 'EIT-REMOTE'
            $response
        }

        $result = Get-EitServerServiceInfo -ComputerName 'EIT-REMOTE' -Name 'Raptor' -ServerExePath $remotePath

        Should -Invoke Invoke-Command -Exactly -Times 1 -ParameterFilter {
            $ComputerName.Count -eq 1 -and $ComputerName[0] -eq 'EIT-REMOTE' -and
                $ScriptBlock -is [scriptblock] -and $ArgumentList.Count -eq 2 -and
                $ArgumentList[0] -eq 'Raptor' -and $ArgumentList[1] -eq $remotePath
        }
        Should -Invoke Start-Process -Exactly -Times 0
        ($result.PSObject.Properties.Name -join ',') | Should -Be ($reportFields -join ',')
        foreach ($field in $reportFields) {
            $result.$field | Should -Be $expected[$field]
        }
    }
}
