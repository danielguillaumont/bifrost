// PACS application servers: Windows Server 2022, spread across availability zones,
// behind an internal load balancer that health-checks the DICOM port.
// No public IPs. The Azure Monitor Agent is installed so Huginn and Muninn can see them.

param location string
param prefix string
param vmCount int
param subnetId string
param adminUsername string
@secure()
param adminPassword string
param tags object

resource lb 'Microsoft.Network/loadBalancers@2024-05-01' = {
  name: 'lb-${prefix}-pacs-internal'
  location: location
  tags: tags
  sku: { name: 'Standard' }
  properties: {
    frontendIPConfigurations: [
      {
        name: 'pacs-frontend'
        zones: ['1', '2', '3']
        properties: {
          subnet: { id: subnetId }
          privateIPAllocationMethod: 'Dynamic'
        }
      }
    ]
    backendAddressPools: [
      { name: 'pacs-backend' }
    ]
    probes: [
      {
        name: 'dicom-port'
        properties: {
          protocol: 'Tcp'
          port: 11112
          intervalInSeconds: 5
          numberOfProbes: 2
        }
      }
    ]
    loadBalancingRules: [
      {
        name: 'dicom'
        properties: {
          frontendIPConfiguration: { id: resourceId('Microsoft.Network/loadBalancers/frontendIPConfigurations', 'lb-${prefix}-pacs-internal', 'pacs-frontend') }
          backendAddressPool: { id: resourceId('Microsoft.Network/loadBalancers/backendAddressPools', 'lb-${prefix}-pacs-internal', 'pacs-backend') }
          probe: { id: resourceId('Microsoft.Network/loadBalancers/probes', 'lb-${prefix}-pacs-internal', 'dicom-port') }
          protocol: 'Tcp'
          frontendPort: 11112
          backendPort: 11112
          idleTimeoutInMinutes: 30
        }
      }
    ]
  }
}

resource nics 'Microsoft.Network/networkInterfaces@2024-05-01' = [for i in range(0, vmCount): {
  name: 'nic-${prefix}-pacs-0${i + 1}'
  location: location
  tags: tags
  properties: {
    ipConfigurations: [
      {
        name: 'ipconfig1'
        properties: {
          subnet: { id: subnetId }
          privateIPAllocationMethod: 'Dynamic'
          loadBalancerBackendAddressPools: [
            { id: lb.properties.backendAddressPools[0].id }
          ]
        }
      }
    ]
  }
}]

resource vms 'Microsoft.Compute/virtualMachines@2024-07-01' = [for i in range(0, vmCount): {
  name: 'vm-${prefix}-pacs-0${i + 1}'
  location: location
  tags: union(tags, { role: 'pacs-app' })
  zones: ['${(i % 3) + 1}']
  identity: { type: 'SystemAssigned' }
  properties: {
    hardwareProfile: { vmSize: 'Standard_D4s_v5' }
    securityProfile: {
      securityType: 'TrustedLaunch'
      uefiSettings: {
        secureBootEnabled: true
        vTpmEnabled: true
      }
    }
    osProfile: {
      computerName: 'pacs0${i + 1}'
      adminUsername: adminUsername
      adminPassword: adminPassword
      windowsConfiguration: {
        enableAutomaticUpdates: false
        patchSettings: {
          patchMode: 'AutomaticByPlatform'
          assessmentMode: 'AutomaticByPlatform'
        }
      }
    }
    storageProfile: {
      imageReference: {
        publisher: 'MicrosoftWindowsServer'
        offer: 'WindowsServer'
        sku: '2022-datacenter-azure-edition'
        version: 'latest'
      }
      osDisk: {
        createOption: 'FromImage'
        managedDisk: { storageAccountType: 'Premium_ZRS' }
      }
    }
    networkProfile: {
      networkInterfaces: [
        { id: nics[i].id }
      ]
    }
  }
}]

resource monitorAgent 'Microsoft.Compute/virtualMachines/extensions@2024-07-01' = [for i in range(0, vmCount): {
  parent: vms[i]
  name: 'AzureMonitorWindowsAgent'
  location: location
  properties: {
    publisher: 'Microsoft.Azure.Monitor'
    type: 'AzureMonitorWindowsAgent'
    typeHandlerVersion: '1.0'
    autoUpgradeMinorVersion: true
    enableAutomaticUpgrade: true
  }
}]
