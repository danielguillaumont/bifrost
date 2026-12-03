// Bifröst: the site-to-site IPsec VPN between the hospital (Midgard) and Azure (Asgard).
// In production you might use ExpressRoute instead; the shape is the same:
// a gateway in Azure, a "local network gateway" that describes the hospital side, and a connection.

param location string
param prefix string
param gatewaySubnetId string
param hospitalAddressSpace string
param hospitalVpnPublicIp string
@secure()
param sharedKey string
param tags object

resource gatewayIp 'Microsoft.Network/publicIPAddresses@2024-05-01' = {
  name: 'pip-${prefix}-bifrost'
  location: location
  tags: tags
  sku: { name: 'Standard' }
  zones: ['1', '2', '3']
  properties: {
    publicIPAllocationMethod: 'Static'
  }
}

resource gateway 'Microsoft.Network/virtualNetworkGateways@2024-05-01' = {
  name: 'vpngw-${prefix}-bifrost'
  location: location
  tags: tags
  properties: {
    gatewayType: 'Vpn'
    vpnType: 'RouteBased'
    sku: {
      name: 'VpnGw2AZ'
      tier: 'VpnGw2AZ'
    }
    ipConfigurations: [
      {
        name: 'default'
        properties: {
          subnet: { id: gatewaySubnetId }
          publicIPAddress: { id: gatewayIp.id }
        }
      }
    ]
  }
}

resource midgard 'Microsoft.Network/localNetworkGateways@2024-05-01' = {
  name: 'lgw-${prefix}-midgard-hospital'
  location: location
  tags: tags
  properties: {
    gatewayIpAddress: hospitalVpnPublicIp
    localNetworkAddressSpace: {
      addressPrefixes: [hospitalAddressSpace]
    }
  }
}

resource connection 'Microsoft.Network/connections@2024-05-01' = {
  name: 'cn-${prefix}-bifrost-midgard'
  location: location
  tags: tags
  properties: {
    connectionType: 'IPsec'
    virtualNetworkGateway1: {
      id: gateway.id
      properties: {}
    }
    localNetworkGateway2: {
      id: midgard.id
      properties: {}
    }
    sharedKey: sharedKey
    connectionProtocol: 'IKEv2'
  }
}
