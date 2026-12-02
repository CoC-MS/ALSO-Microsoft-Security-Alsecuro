# Location of the PowerShell modules that ship with ALSecuro (Exchange Online, Az, ...), reused by the Purview toolkit and the Azure audit so nothing has to be downloaded.
function Get-AsoZtRoot { Join-Path (Get-AsoRoot) 'vendor/zerotrust' }
