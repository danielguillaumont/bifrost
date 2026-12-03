<#
.SYNOPSIS
    Export a real Azure subscription into the estate format Heimdall audits.

.DESCRIPTION
    Read-only: uses Azure Resource Graph and role assignment listings, changes nothing.
    Needs the Azure CLI, `az login`, the resource-graph extension, and Reader on the subscription.
    Then audit it with:  bifrost heimdall --estate estate/my-subscription.json

.EXAMPLE
    az login
    az extension add --name resource-graph
    .\scripts\Export-AzureEstate.ps1 -SubscriptionId <id> -OutFile estate\my-subscription.json
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$SubscriptionId,
    [string]$OutFile = 'estate/exported-estate.json',
    [string[]]$AllowedLocations = @('canadacentral', 'canadaeast')
)

$ErrorActionPreference = 'Stop'
az account set --subscription $SubscriptionId | Out-Null
$sub = az account show --query '{id:id, name:name}' -o json | ConvertFrom-Json

# One Resource Graph query pulls exactly the properties Heimdall's rules read.
$kql = @'
resources
| where type in~ ('microsoft.storage/storageaccounts','microsoft.network/networksecuritygroups',
                  'microsoft.keyvault/vaults','microsoft.compute/virtualmachines',
                  'microsoft.network/connections','microsoft.network/loadbalancers',
                  'microsoft.recoveryservices/vaults','microsoft.network/virtualnetworks')
| project id, name, type, resourceGroup, location, tags, properties
'@
$rows = (az graph query -q $kql --subscriptions $SubscriptionId --first 1000 -o json | ConvertFrom-Json).data

# Which VMs are protected by Azure Backup
$protected = @{}
(az graph query -q "recoveryservicesresources | where type =~ 'microsoft.recoveryservices/vaults/backupfabrics/protectioncontainers/protecteditems' | project vm = tolower(tostring(properties.sourceResourceId))" --subscriptions $SubscriptionId -o json | ConvertFrom-Json).data |
    ForEach-Object { $protected[$_.vm] = $true }

# Which resources send diagnostic logs somewhere
function Get-DiagnosticsWorkspace($id) {
    $ds = az monitor diagnostic-settings list --resource $id -o json 2>$null | ConvertFrom-Json
    if ($ds -and $ds.Count -gt 0 -and $ds[0].workspaceId) { return ($ds[0].workspaceId -split '/')[-1] }
    return $null
}

# Resource Graph returns types in lower case; Heimdall's rules use the canonical casing.
$typeNames = @{}
'Microsoft.Storage/storageAccounts', 'Microsoft.Network/networkSecurityGroups', 'Microsoft.KeyVault/vaults',
'Microsoft.Compute/virtualMachines', 'Microsoft.Network/connections', 'Microsoft.Network/loadBalancers',
'Microsoft.RecoveryServices/vaults', 'Microsoft.Network/virtualNetworks' | ForEach-Object { $typeNames[$_.ToLower()] = $_ }

$resources = foreach ($r in $rows) {
    $p = $r.properties
    $type = $typeNames[$r.type.ToLower()]
    $props = [ordered]@{ diagnosticsWorkspace = Get-DiagnosticsWorkspace $r.id }
    switch -Wildcard ($r.type.ToLower()) {
        'microsoft.storage/storageaccounts' {
            $blob = az storage account blob-service-properties show --ids "$($r.id)/blobServices/default" -o json 2>$null | ConvertFrom-Json
            $props.allowBlobPublicAccess   = [bool]$p.allowBlobPublicAccess
            $props.minimumTlsVersion       = $p.minimumTlsVersion
            $props.supportsHttpsTrafficOnly = [bool]$p.supportsHttpsTrafficOnly
            $props.blobSoftDeleteDays      = if ($blob.deleteRetentionPolicy.enabled) { $blob.deleteRetentionPolicy.days } else { 0 }
        }
        'microsoft.network/networksecuritygroups' {
            $props.securityRules = @($p.securityRules | ForEach-Object {
                [ordered]@{
                    name = $_.name; direction = $_.properties.direction; access = $_.properties.access
                    protocol = $_.properties.protocol; priority = $_.properties.priority
                    sourceAddressPrefix = $_.properties.sourceAddressPrefix
                    destinationPortRange = $_.properties.destinationPortRange
                }
            })
        }
        'microsoft.keyvault/vaults' {
            $props.enableRbacAuthorization = [bool]$p.enableRbacAuthorization
            $props.enableSoftDelete        = [bool]$p.enableSoftDelete
            $props.enablePurgeProtection   = [bool]$p.enablePurgeProtection
        }
        'microsoft.compute/virtualmachines' {
            $props.osType           = $p.storageProfile.osDisk.osType
            $props.backupProtected  = $protected.ContainsKey($r.id.ToLower())
            $props.encryptionAtHost = [bool]$p.securityProfile.encryptionAtHost
        }
        'microsoft.network/connections' {
            $props.connectionStatus = $p.connectionStatus
        }
    }
    [ordered]@{
        name = $r.name; type = $type; resourceGroup = $r.resourceGroup; location = $r.location
        tags = if ($r.tags) { $r.tags } else { @{} }; properties = $props
    }
}

$roles = az role assignment list --all --include-inherited -o json | ConvertFrom-Json | ForEach-Object {
    [ordered]@{
        principal     = if ($_.principalName) { $_.principalName } else { $_.principalId }
        principalType = if ($_.principalName -like '*#EXT#*') { 'Guest' } else { $_.principalType }
        role          = $_.roleDefinitionName
        scope         = $_.scope
        assignment    = 'Active'   # PIM-eligible assignments are not listed here, so these are all standing
    }
}

$estate = [ordered]@{
    subscription    = $sub
    policy          = @{ allowedLocations = $AllowedLocations; requiredTags = @('owner', 'dataClass') }
    resources       = @($resources)
    roleAssignments = @($roles)
    telemetry       = @{}
}
$estate | ConvertTo-Json -Depth 8 | Out-File -Encoding utf8 $OutFile
Write-Host "Exported $(@($resources).Count) resources and $(@($roles).Count) role assignments to $OutFile"
