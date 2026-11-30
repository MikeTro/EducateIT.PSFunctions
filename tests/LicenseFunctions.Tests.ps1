# ===========================================================================
# LicenseFunctions.Tests.ps1
# ===========================================================================
# (c)2026 by EducateIT GmbH. http://educateit.ch/ info@educateit.ch
# Version 1.0
#
# Pester tests for LicenseFunctions.ps1
#
# History:
#   V1.0 - 21.08.2026 - M.Trojahn - Initial creation
#									 
#
#
# ===========================================================================
# Requires -Module Pester -Version 5.5.5
# Run with: -Path .\LicenseFunctions.Tests.ps1 -Output Detailed 

BeforeAll `
{
    Import-Module EducateIT.PSFunctions `
        -MinimumVersion 3.0.6.0 `
        -Force
}


Describe 'Register-EitLicense' `
{
    InModuleScope EducateIT.PSFunctions `
    {
        BeforeEach {
            $script:TestApplication = Join-Path $TestDrive 'Test Application.exe'
            [System.IO.File]::WriteAllText($script:TestApplication, '')

            $script:ProcessExitCode = 0
            $script:ProcessError = $null
            $script:ProcessStandardOutput = 'Standard output'
            $script:ProcessStandardError = ''
            $script:TempOutputPath = $null
            $script:TempErrorPath = $null
            $script:OutputFileExisted = $false
            $script:ErrorFileExisted = $false

            Mock Start-Process {
                $script:TempOutputPath = $RedirectStandardOutput
                $script:TempErrorPath = $RedirectStandardError
                $script:OutputFileExisted = [System.IO.File]::Exists($RedirectStandardOutput)
                $script:ErrorFileExisted = [System.IO.File]::Exists($RedirectStandardError)

                if ($script:ProcessError) {
                    throw $script:ProcessError
                }

                [System.IO.File]::WriteAllText($RedirectStandardOutput, $script:ProcessStandardOutput)
                [System.IO.File]::WriteAllText($RedirectStandardError, $script:ProcessStandardError)
                [pscustomobject]@{ ExitCode = $script:ProcessExitCode }
            }
        }

        AfterEach {
            foreach ($tempPath in $script:TempOutputPath, $script:TempErrorPath) {
                if ($tempPath) {
                    [System.IO.File]::Delete($tempPath)
                }
            }
        }


        Context 'Activate parameter set' `
        {
            It 'activates the application successfully' `
            {
                $result = Register-EitLicense `
                    -Application $script:TestApplication `
                    -Activate `
                    -License 'ABCDE-12345'

                $result.Success |
                    Should -BeTrue

                $result.Mode |
                    Should -Be 'Activate'

                $result.ExitCode |
                    Should -Be 0

                $result.Message |
                    Should -Be 'Successfully activated application.'

                $result.Application |
                    Should -Be $script:TestApplication

                $result.StandardOutput |
                    Should -Be 'Standard output'
            }


            It 'passes the correct activation argument to Start-Process' `
            {
                Register-EitLicense `
                    -Application $script:TestApplication `
                    -Activate `
                    -License 'ABCDE-12345' |
                    Out-Null

                Should -Invoke Start-Process `
                    -Times 1 `
                    -Exactly `
                    -ParameterFilter `
                    {
                        $FilePath -eq $script:TestApplication -and
                        $ArgumentList -eq '--license-activate=ABCDE-12345'
                    }
            }


            It 'defines License as mandatory for Activate' `
            {
                $command = Get-Command Register-EitLicense

                $activateParameterSet = $command.ParameterSets |
                    Where-Object `
                    {
                        $_.Name -eq 'Activate'
                    }

                $licenseParameter = $activateParameterSet.Parameters |
                    Where-Object `
                    {
                        $_.Name -eq 'License'
                    }

                $licenseParameter.IsMandatory |
                    Should -BeTrue
            }


            It 'rejects an empty License value' `
            {
                {
                    Register-EitLicense `
                        -Application $script:TestApplication `
                        -Activate `
                        -License ''
                } |
                    Should -Throw
            }
        }


        Context 'Reactivate parameter set' `
        {
            It 'reactivates the application successfully' `
            {
                $result = Register-EitLicense `
                    -Application $script:TestApplication `
                    -Reactivate

                $result.Success |
                    Should -BeTrue

                $result.Mode |
                    Should -Be 'Reactivate'

                $result.ExitCode |
                    Should -Be 0

                $result.Message |
                    Should -Be 'Successfully reactivated application.'
            }


            It 'passes the correct reactivation argument to Start-Process' `
            {
                Register-EitLicense `
                    -Application $script:TestApplication `
                    -Reactivate |
                    Out-Null

                Should -Invoke Start-Process `
                    -Times 1 `
                    -Exactly `
                    -ParameterFilter `
                    {
                        $FilePath -eq $script:TestApplication -and
                        $ArgumentList -eq '--license-reactivate'
                    }
            }


            It 'does not contain License as a parameter in Reactivate parameter set' `
            {
                $command = Get-Command Register-EitLicense

                $reactivateParameterSet = $command.ParameterSets |
                    Where-Object `
                    {
                        $_.Name -eq 'Reactivate'
                    }

                $licenseParameter = $reactivateParameterSet.Parameters |
                    Where-Object `
                    {
                        $_.Name -eq 'License'
                    }

                $licenseParameter |
                    Should -BeNullOrEmpty
            }
        }


        Context 'Parameter sets' `
        {
            It 'defines Activate and Reactivate parameter sets' `
            {
                $command = Get-Command Register-EitLicense

                $command.ParameterSets.Name |
                    Should -Contain 'Activate'

                $command.ParameterSets.Name |
                    Should -Contain 'Reactivate'
            }


            It 'defines Application as mandatory for Activate' `
            {
                $command = Get-Command Register-EitLicense

                $parameterSet = $command.ParameterSets |
                    Where-Object `
                    {
                        $_.Name -eq 'Activate'
                    }

                $parameter = $parameterSet.Parameters |
                    Where-Object `
                    {
                        $_.Name -eq 'Application'
                    }

                $parameter.IsMandatory |
                    Should -BeTrue
            }


            It 'defines Application as mandatory for Reactivate' `
            {
                $command = Get-Command Register-EitLicense

                $parameterSet = $command.ParameterSets |
                    Where-Object `
                    {
                        $_.Name -eq 'Reactivate'
                    }

                $parameter = $parameterSet.Parameters |
                    Where-Object `
                    {
                        $_.Name -eq 'Application'
                    }

                $parameter.IsMandatory |
                    Should -BeTrue
            }
        }


        Context 'Application validation' `
        {
            It 'returns an error when the application does not exist' `
            {
                $missingApplication = Join-Path $TestDrive 'Missing Application.exe'

                $result = Register-EitLicense `
                    -Application $missingApplication `
                    -Reactivate

                $result.Success |
                    Should -BeFalse

                $result.Message |
                    Should -Match 'does not exist'

                Should -Invoke Start-Process `
                    -Times 0
            }
        }


        Context 'Process errors' `
        {
            It 'returns an error when the application returns a non-zero exit code' `
            {
                $script:ProcessExitCode = 10

                $result = Register-EitLicense `
                    -Application $script:TestApplication `
                    -Reactivate

                $result.Success |
                    Should -BeFalse

                $result.ExitCode |
                    Should -Be 10

                $result.Message |
                    Should -Match 'Exit code: 10'
            }


            It 'includes StandardError in the returned error message' `
            {
                $script:ProcessExitCode = 1
                $script:ProcessStandardOutput = ''
                $script:ProcessStandardError = 'Found no valid subscription code in the settings'

                $result = Register-EitLicense `
                    -Application $script:TestApplication `
                    -Reactivate

                $result.Success |
                    Should -BeFalse

                $result.ExitCode |
                    Should -Be 1

                $result.Message |
                    Should -Match 'Found no valid subscription code in the settings'
            }


            It 'does not fail when StandardError contains text and ExitCode is zero' `
            {
                $script:ProcessStandardOutput = 'Operation successful'
                $script:ProcessStandardError = 'This is only a warning'

                $result = Register-EitLicense `
                    -Application $script:TestApplication `
                    -Reactivate

                $result.Success |
                    Should -BeTrue

                $result.ExitCode |
                    Should -Be 0

                $result.StandardError |
                    Should -Be 'This is only a warning'
            }


            It 'handles a Start-Process exception' `
            {
                $script:ProcessError = 'Unable to start process'

                $result = Register-EitLicense `
                    -Application $script:TestApplication `
                    -Reactivate

                $result.Success |
                    Should -BeFalse

                $result.Message |
                    Should -Match 'Unable to start process'
            }
			
			It 'handles Raptor V4.48.0 license errors written to StandardOutput' `
			{
				$script:ProcessExitCode = 9
				$script:ProcessStandardOutput = @'
EducateIT Raptor V4.48.0 - License System
Found no valid subscription code in the settings.
EducateIT Raptor V4.48.0 - Service Error
The license system reported an error.
'@

				$result = Register-EitLicense `
					-Application $script:TestApplication `
					-Reactivate

				$result.Success | Should -BeFalse
				$result.ExitCode | Should -Be 9

				$result.StandardOutput |
					Should -Match 'Found no valid subscription code in the settings'

				$result.Message |
					Should -Match 'Found no valid subscription code in the settings'

				$result.StandardError |
					Should -BeNullOrEmpty

				Should -Invoke Start-Process `
					-Times 1 `
					-Exactly
			}
			
        }


        Context 'Temporary file cleanup' `
        {
            It 'creates two temporary files before starting the process' `
            {
                Register-EitLicense `
                    -Application $script:TestApplication `
                    -Reactivate |
                    Out-Null

                $script:TempOutputPath | Should -Not -Be $script:TempErrorPath
                $script:OutputFileExisted | Should -BeTrue
                $script:ErrorFileExisted | Should -BeTrue
            }


            It 'removes both temporary files after successful execution' `
            {
                $result = Register-EitLicense `
                    -Application $script:TestApplication `
                    -Reactivate

                $result.Success | Should -BeTrue
                $script:TempOutputPath | Should -Not -BeNullOrEmpty
                $script:TempErrorPath | Should -Not -BeNullOrEmpty
                [System.IO.File]::Exists($script:TempOutputPath) | Should -BeFalse
                [System.IO.File]::Exists($script:TempErrorPath) | Should -BeFalse
            }


            It 'removes temporary files when Start-Process fails' `
            {
                $script:ProcessError = 'Process failure'

                $result = Register-EitLicense `
                    -Application $script:TestApplication `
                    -Reactivate

                $result.Success | Should -BeFalse
                $result.Message | Should -Match 'Process failure'
                $script:OutputFileExisted | Should -BeTrue
                $script:ErrorFileExisted | Should -BeTrue
                [System.IO.File]::Exists($script:TempOutputPath) | Should -BeFalse
                [System.IO.File]::Exists($script:TempErrorPath) | Should -BeFalse
            }
        }


        Context 'Return object' `
        {
            It 'returns all expected properties' `
            {
                $result = Register-EitLicense `
                    -Application $script:TestApplication `
                    -Reactivate

                $result.PSObject.Properties.Name |
                    Should -Contain 'Success'

                $result.PSObject.Properties.Name |
                    Should -Contain 'Message'

                $result.PSObject.Properties.Name |
                    Should -Contain 'Application'

                $result.PSObject.Properties.Name |
                    Should -Contain 'Mode'

                $result.PSObject.Properties.Name |
                    Should -Contain 'ExitCode'

                $result.PSObject.Properties.Name |
                    Should -Contain 'StandardOutput'

                $result.PSObject.Properties.Name |
                    Should -Contain 'StandardError'
            }


            It 'returns exactly seven result properties' `
            {
                $result = Register-EitLicense `
                    -Application $script:TestApplication `
                    -Reactivate

                @($result.PSObject.Properties).Count |
                    Should -Be 7
            }
        }
		
		Context 'ProxyServer parameter' `
		{
			It 'passes the proxy argument during reactivation' `
			{
				$result = Register-EitLicense `
					-Application $script:TestApplication `
					-Reactivate `
					-ProxyServer 'http://192.168.1.10:8888'

				$result.Success | Should -BeTrue
				$result.Mode | Should -Be 'Reactivate'

				Should -Invoke Start-Process `
					-Times 1 `
					-Exactly `
					-ParameterFilter `
					{
						$FilePath -eq $script:TestApplication -and
						$ArgumentList -eq '--license-reactivate --license-proxy=http://192.168.1.10:8888'
					}
			}

			It 'passes the proxy argument during activation' `
			{
				$result = Register-EitLicense `
					-Application $script:TestApplication `
					-Activate `
					-License 'ABCDE-12345' `
					-ProxyServer 'http://192.168.1.10:8888'

				$result.Success | Should -BeTrue
				$result.Mode | Should -Be 'Activate'

				Should -Invoke Start-Process `
					-Times 1 `
					-Exactly `
					-ParameterFilter `
					{
						$FilePath -eq $script:TestApplication -and
						$ArgumentList -eq '--license-activate=ABCDE-12345 --license-proxy=http://192.168.1.10:8888'
					}
			}

			It 'does not add a proxy argument when ProxyServer is omitted' `
			{
				$result = Register-EitLicense `
					-Application $script:TestApplication `
					-Reactivate

				$result.Success | Should -BeTrue

				Should -Invoke Start-Process `
					-Times 1 `
					-Exactly `
					-ParameterFilter `
					{
						$ArgumentList -eq '--license-reactivate'
					}
			}

			It 'supports a proxy hostname instead of an IP address' `
			{
				$result = Register-EitLicense `
					-Application $script:TestApplication `
					-Reactivate `
					-ProxyServer 'http://proxy.example.local:3128'

				$result.Success | Should -BeTrue

				Should -Invoke Start-Process `
					-Times 1 `
					-Exactly `
					-ParameterFilter `
					{
						$ArgumentList -eq '--license-reactivate --license-proxy=http://proxy.example.local:3128'
					}
			}

			It 'rejects a proxy URL without an explicit port' `
			{
				{
					Register-EitLicense `
						-Application $script:TestApplication `
						-Reactivate `
						-ProxyServer 'http://proxyserver'
				} | Should -Throw

				Should -Invoke Start-Process -Times 0
			}

			It 'rejects an invalid proxy port' `
			{
				{
					Register-EitLicense `
						-Application $script:TestApplication `
						-Reactivate `
						-ProxyServer 'http://proxyserver:99999'
				} | Should -Throw

				Should -Invoke Start-Process -Times 0
			}

			It 'rejects HTTPS when only HTTP is supported' `
			{
				{
					Register-EitLicense `
						-Application $script:TestApplication `
						-Reactivate `
						-ProxyServer 'https://proxyserver:8888'
				} | Should -Throw

				Should -Invoke Start-Process -Times 0
			}

			It 'rejects a proxy URL containing a path' `
			{
				{
					Register-EitLicense `
						-Application $script:TestApplication `
						-Reactivate `
						-ProxyServer 'http://proxyserver:8888/proxy'
				} | Should -Throw

				Should -Invoke Start-Process -Times 0
			}

			It 'rejects an empty proxy URL when explicitly supplied' `
			{
				{
					Register-EitLicense `
						-Application $script:TestApplication `
						-Reactivate `
						-ProxyServer ''
				} | Should -Throw

				Should -Invoke Start-Process -Times 0
			}

			It 'defines ProxyServer in both parameter sets' `
			{
				$command = Get-Command Register-EitLicense

				foreach ($parameterSetName in @('Activate', 'Reactivate'))
				{
					$parameterSet = $command.ParameterSets |
						Where-Object `
						{
							$_.Name -eq $parameterSetName
						}

					$proxyParameter = $parameterSet.Parameters |
						Where-Object `
						{
							$_.Name -eq 'ProxyServer'
						}

					$proxyParameter | Should -Not -BeNullOrEmpty
					$proxyParameter.IsMandatory | Should -BeFalse
				}
			}

			It 'passes the activation license and proxy as separate arguments' `
			{
				$result = Register-EitLicense `
					-Application $script:TestApplication `
					-Activate `
					-License 'ABCDE-12345' `
					-ProxyServer 'http://10.0.61.197:8888'

				$result.Success | Should -BeTrue

				Should -Invoke Start-Process `
					-Times 1 `
					-Exactly

				Should -Invoke Start-Process `
					-Times 1 `
					-Exactly `
					-ParameterFilter `
					{
						$ArgumentList -eq '--license-activate=ABCDE-12345 --license-proxy=http://10.0.61.197:8888'
					}
			}
		}
    }
}
