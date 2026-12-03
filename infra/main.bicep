// Asgard: the Azure side of a small cloud PACS.
// Deploy into an existing resource group:
//   az deployment group what-if -g rg-asgard-pacs-cc -f infra/main.bicep -p infra/main.bicepparam
// The VPN gateway (Bifröst) and the VMs cost real money, so both are off by default.

targetScope = 'resourceGroup'

@description('Healthcare data stays in Canada.')
@allowed(['canadacentral', 'canadaeast'])
param location string = 'canadacentral'

@description('Short name used in every resource name.')
param prefix string = 'asgard'

@description('Address space of the on-prem hospital network (Midgard).')
param hospitalAddressSpace string = '10.50.0.0/16'

@description('Public IP of the hospital VPN device. Only used when deployBifrost is true.')
param hospitalVpnPublicIp string = '203.0.113.10'

@description('Build the site-to-site VPN to the hospital (about CAD 500 a month).')
param deployBifrost bool = false

@secure()
@description('IPsec pre-shared key for the Bifröst connection.')
param bifrostSharedKey string = ''

@description('Number of PACS application VMs behind the internal load balancer.')
@minValue(0)
@maxValue(4)
param pacsVmCount int = 0

param adminUsername string = 'asgardadmin'

@secure()
param adminPassword string = ''

@description('Who gets the "server stopped sending heartbeats" alert.')
param alertEmail string = 'cloudops@asgard.example'

var tags = {
  owner: 'cloudops'
  dataClass: 'PHI'
  project: 'bifrost'
}

module network 'modules/network.bicep' = {
  name: 'network'
  params: {
    location: location
    prefix: prefix
    hospitalAddressSpace: hospitalAddressSpace
    tags: tags
  }
}

module monitoring 'modules/monitoring.bicep' = {
  name: 'monitoring'
  params: {
    location: location
    prefix: prefix
    alertEmail: alertEmail
    tags: tags
  }
}

module storage 'modules/storage.bicep' = {
  name: 'storage'
  params: {
    location: location
    prefix: prefix
    workspaceId: monitoring.outputs.workspaceId
    tags: tags
  }
}

module keyVault 'modules/keyvault.bicep' = {
  name: 'keyvault'
  params: {
    location: location
    prefix: prefix
    workspaceId: monitoring.outputs.workspaceId
    tags: tags
  }
}

module mimir 'modules/mimir.bicep' = {
  name: 'mimir'
  params: {
    location: location
    prefix: prefix
    tags: tags
  }
}

module bifrost 'modules/bifrost.bicep' = if (deployBifrost) {
  name: 'bifrost'
  params: {
    location: location
    prefix: prefix
    gatewaySubnetId: network.outputs.gatewaySubnetId
    hospitalAddressSpace: hospitalAddressSpace
    hospitalVpnPublicIp: hospitalVpnPublicIp
    sharedKey: bifrostSharedKey
    tags: tags
  }
}

module compute 'modules/compute.bicep' = if (pacsVmCount > 0) {
  name: 'compute'
  params: {
    location: location
    prefix: prefix
    vmCount: pacsVmCount
    subnetId: network.outputs.appSubnetId
    adminUsername: adminUsername
    adminPassword: adminPassword
    tags: tags
  }
}

// Guardrail: Azure Policy refuses any new resource outside Canada.
resource allowedLocations 'Microsoft.Authorization/policyAssignments@2024-04-01' = {
  name: '${prefix}-allowed-locations'
  properties: {
    displayName: 'Healthcare data stays in Canada'
    policyDefinitionId: '/providers/Microsoft.Authorization/policyDefinitions/e56962a6-4747-49cd-b67b-bf8b01975c4c'
    parameters: {
      listOfAllowedLocations: {
        value: ['canadacentral', 'canadaeast']
      }
    }
  }
}

output imageStorageAccount string = storage.outputs.name
output keyVaultName string = keyVault.outputs.name
output workspaceName string = monitoring.outputs.workspaceName
