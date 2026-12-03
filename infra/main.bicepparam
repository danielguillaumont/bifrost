using 'main.bicep'

param location = 'canadacentral'
param prefix = 'asgard'
param hospitalAddressSpace = '10.50.0.0/16'

// Turn these on only when you are ready to pay for them.
param deployBifrost = false
param pacsVmCount = 0

// Secrets come from the pipeline or Key Vault, never from this file.
param bifrostSharedKey = readEnvironmentVariable('BIFROST_SHARED_KEY', '')
param adminPassword = readEnvironmentVariable('ASGARD_ADMIN_PASSWORD', '')
