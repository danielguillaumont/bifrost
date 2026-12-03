// The Asgard network: app and data tiers, plus room for the VPN gateway and Bastion.
// DICOM (11112) and HL7 (2575) are reachable only from the hospital, over Bifröst.
// There is no RDP or SSH from the internet: admins come in through Azure Bastion.

param location string
param prefix string
param hospitalAddressSpace string
param tags object

var appSubnet = '10.10.1.0/24'
var dataSubnet = '10.10.2.0/24'

resource nsgApp 'Microsoft.Network/networkSecurityGroups@2024-05-01' = {
  name: 'nsg-${prefix}-app'
  location: location
  tags: tags
  properties: {
    securityRules: [
      {
        name: 'allow-dicom-from-midgard'
        properties: {
          priority: 100
          direction: 'Inbound'
          access: 'Allow'
          protocol: 'Tcp'
          sourceAddressPrefix: hospitalAddressSpace
          sourcePortRange: '*'
          destinationAddressPrefix: appSubnet
          destinationPortRange: '11112'
        }
      }
      {
        name: 'allow-hl7-mllp-from-midgard'
        properties: {
          priority: 110
          direction: 'Inbound'
          access: 'Allow'
          protocol: 'Tcp'
          sourceAddressPrefix: hospitalAddressSpace
          sourcePortRange: '*'
          destinationAddressPrefix: appSubnet
          destinationPortRange: '2575'
        }
      }
      {
        name: 'allow-viewer-https-from-midgard'
        properties: {
          priority: 120
          direction: 'Inbound'
          access: 'Allow'
          protocol: 'Tcp'
          sourceAddressPrefix: hospitalAddressSpace
          sourcePortRange: '*'
          destinationAddressPrefix: appSubnet
          destinationPortRange: '443'
        }
      }
      {
        name: 'deny-internet-inbound'
        properties: {
          priority: 4000
          direction: 'Inbound'
          access: 'Deny'
          protocol: '*'
          sourceAddressPrefix: 'Internet'
          sourcePortRange: '*'
          destinationAddressPrefix: '*'
          destinationPortRange: '*'
        }
      }
    ]
  }
}

resource nsgData 'Microsoft.Network/networkSecurityGroups@2024-05-01' = {
  name: 'nsg-${prefix}-data'
  location: location
  tags: tags
  properties: {
    securityRules: [
      {
        name: 'allow-sql-from-app'
        properties: {
          priority: 100
          direction: 'Inbound'
          access: 'Allow'
          protocol: 'Tcp'
          sourceAddressPrefix: appSubnet
          sourcePortRange: '*'
          destinationAddressPrefix: dataSubnet
          destinationPortRange: '1433'
        }
      }
      {
        name: 'deny-vnet-inbound'
        properties: {
          priority: 4000
          direction: 'Inbound'
          access: 'Deny'
          protocol: '*'
          sourceAddressPrefix: 'VirtualNetwork'
          sourcePortRange: '*'
          destinationAddressPrefix: '*'
          destinationPortRange: '*'
        }
      }
    ]
  }
}

resource vnet 'Microsoft.Network/virtualNetworks@2024-05-01' = {
  name: 'vnet-${prefix}'
  location: location
  tags: tags
  properties: {
    addressSpace: {
      addressPrefixes: ['10.10.0.0/16']
    }
    subnets: [
      {
        name: 'snet-app'
        properties: {
          addressPrefix: appSubnet
          networkSecurityGroup: { id: nsgApp.id }
        }
      }
      {
        name: 'snet-data'
        properties: {
          addressPrefix: dataSubnet
          networkSecurityGroup: { id: nsgData.id }
        }
      }
      {
        name: 'AzureBastionSubnet'
        properties: {
          addressPrefix: '10.10.254.0/26'
        }
      }
      {
        name: 'GatewaySubnet'
        properties: {
          addressPrefix: '10.10.255.0/27'
        }
      }
    ]
  }
}

output vnetId string = vnet.id
output appSubnetId string = vnet.properties.subnets[0].id
output dataSubnetId string = vnet.properties.subnets[1].id
output gatewaySubnetId string = vnet.properties.subnets[3].id
