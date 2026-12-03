// Huginn and Muninn's nest: one Log Analytics workspace that every resource sends logs to,
// plus one alert that pages the on-call engineer when a server stops sending heartbeats.

param location string
param prefix string
param alertEmail string
param tags object

resource workspace 'Microsoft.OperationalInsights/workspaces@2023-09-01' = {
  name: 'log-${prefix}'
  location: location
  tags: tags
  properties: {
    sku: { name: 'PerGB2018' }
    retentionInDays: 90
  }
}

resource onCall 'Microsoft.Insights/actionGroups@2023-01-01' = {
  name: 'ag-${prefix}-oncall'
  location: 'global'
  tags: tags
  properties: {
    groupShortName: 'gjallarhorn'
    enabled: true
    emailReceivers: [
      {
        name: 'cloudops'
        emailAddress: alertEmail
        useCommonAlertSchema: true
      }
    ]
  }
}

resource heartbeatAlert 'Microsoft.Insights/scheduledQueryRules@2023-03-15-preview' = {
  name: 'alert-${prefix}-heartbeat-missing'
  location: location
  tags: tags
  properties: {
    displayName: 'Gjallarhorn: a server stopped sending heartbeats'
    severity: 1
    enabled: true
    scopes: [workspace.id]
    evaluationFrequency: 'PT5M'
    windowSize: 'PT15M'
    criteria: {
      allOf: [
        {
          query: loadTextContent('../kql/heartbeat-missing.kql')
          timeAggregation: 'Count'
          operator: 'GreaterThan'
          threshold: 0
          failingPeriods: {
            numberOfEvaluationPeriods: 1
            minFailingPeriodsToAlert: 1
          }
        }
      ]
    }
    actions: {
      actionGroups: [onCall.id]
    }
  }
}

output workspaceId string = workspace.id
output workspaceName string = workspace.name
