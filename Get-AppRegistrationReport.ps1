<#
.SYNOPSIS
    Generates an HTML report of Azure AD App Registrations and their Microsoft Graph permissions.

.DESCRIPTION
    Connects to Microsoft Graph, retrieves all app registrations in the tenant,
    resolves their delegated and application (role) Microsoft Graph permissions,
    and outputs a styled HTML report with their last reported sign-in activity.

    Last Activity is the latest timestamp from the service principal summary or
    the current tenant's retained sign-in logs, including failed or incomplete
    attempts. Each log category shows the UTC date and outcome of its latest
    attempt (error code 0 means success; a missing status is unknown).
    Both sources use a 30-day window. Graph requests one event per app and category.
    Log Analytics runs one aggregate KQL query per exported table for all apps.
    Microsoft and other service principal events share the Service principal column.
    The console shows progress, elapsed time per sign-in query and total time
    per registration in milliseconds.
    It matches both clients and target APIs. Managed identities have no registration
    row of their own, but their sign-ins to registered resources count for those APIs.
    The summary may predate the log window. Other tenants and archives aren't queried.
    Both Graph beta APIs are subject to change and not supported for production use.
    See https://learn.microsoft.com/graph/api/resources/serviceprincipalsigninactivity?view=graph-rest-beta
    and https://learn.microsoft.com/graph/api/signin-list?view=graph-rest-beta

    Both modes use Graph for registrations, permissions and the activity summary.
    Graph activity reporting requires Microsoft Entra ID P1 or P2 and consent for
    AuditLog.Read.All (delegated or application, depending on authentication).
    Delegated callers also need a supported role such as Reports Reader.
    Incomplete coverage is flagged in the report. Available evidence is still shown;
    missing timestamps are not proof that an application was never used.

.PARAMETER OutputPath
    Path for the generated HTML file. Defaults to AppRegistrationReport.html in the current directory.

.PARAMETER TenantId
    Optional tenant ID. If omitted, the interactive login determines the tenant.

.PARAMETER SignInSource
    Graph (default) queries /beta/auditLogs/signIns. LogAnalytics uses the
    Az.Accounts and Az.OperationalInsights modules in a separate PowerShell
    process to avoid Graph/Az dependency conflicts. The script signs in to
    Azure with the selected AuthMethod; no prior Connect-AzAccount is needed.
    The identity needs workspace query access
    (for example, Log Analytics Reader). Interactive users may be prompted twice.

.PARAMETER WorkspaceId
    Log Analytics workspace (customer) GUID. Required for LogAnalytics only.
    Use a workspace receiving only this tenant's Entra logs: the Microsoft
    service principal table has no AADTenantId field. Only ingested events
    are available; enabling export does not backfill previous sign-ins.

.PARAMETER AuthMethod
    Authentication method to use. Valid values:
      Interactive      - Browser-based interactive login (default)
      DeviceCode       - Device code flow for headless/remote sessions
      ClientSecret     - Service principal with client secret
      Certificate      - Service principal with certificate thumbprint
      ManagedIdentity  - Azure Managed Identity (system or user-assigned)

.PARAMETER ClientId
    Application (client) ID for ClientSecret, Certificate, or user-assigned ManagedIdentity auth.

.PARAMETER ClientSecret
    Client secret value for ClientSecret auth. Prefer ClientSecretCredential or environment
    variables over passing secrets on the command line.

.PARAMETER CertificateThumbprint
    Certificate thumbprint for Certificate auth. The certificate must be in the current user's
    certificate store.

.EXAMPLE
    .\Get-AppRegistrationReport.ps1
    Interactive browser login.

.EXAMPLE
    .\Get-AppRegistrationReport.ps1 -SignInSource LogAnalytics -WorkspaceId "11111111-2222-3333-4444-555555555555"
    Query exported sign-ins instead of the Graph sign-in log endpoint.

.EXAMPLE
    .\Get-AppRegistrationReport.ps1 -AuthMethod DeviceCode -TenantId "contoso.onmicrosoft.com"
    Device code flow for headless sessions.

.EXAMPLE
    .\Get-AppRegistrationReport.ps1 -AuthMethod ClientSecret -TenantId "contoso.onmicrosoft.com" -ClientId "00000000-0000-0000-0000-000000000000" -ClientSecret (Read-Host -AsSecureString "Secret")
    Service principal with client secret.

.EXAMPLE
    .\Get-AppRegistrationReport.ps1 -AuthMethod Certificate -TenantId "contoso.onmicrosoft.com" -ClientId "00000000-0000-0000-0000-000000000000" -CertificateThumbprint "A1B2C3..."
    Service principal with certificate.

.EXAMPLE
    .\Get-AppRegistrationReport.ps1 -AuthMethod ManagedIdentity
    System-assigned managed identity on an Azure host.
#>

[CmdletBinding()]
param(
    [string]$OutputPath = (Join-Path $PSScriptRoot "AppRegistrationReport.html"),
    [string]$TenantId,
    [ValidateSet("Interactive", "DeviceCode", "ClientSecret", "Certificate", "ManagedIdentity")]
    [string]$AuthMethod = "Interactive",
    [string]$ClientId,
    [SecureString]$ClientSecret,
    [string]$CertificateThumbprint,
    [ValidateSet("Graph", "LogAnalytics")]
    [string]$SignInSource = "Graph",
    [guid]$WorkspaceId
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# ── 1. Ensure the required modules are available ──────────────────────────
$requiredModules = @("Microsoft.Graph.Authentication", "Microsoft.Graph.Applications")
$useWorkspace = $SignInSource -eq "LogAnalytics"
if ($useWorkspace) {
    if (-not $WorkspaceId -or $WorkspaceId -eq [guid]::Empty) {
        throw "WorkspaceId is required for LogAnalytics. Use the workspace (customer) GUID."
    }
    $requiredModules += "Az.Accounts", "Az.OperationalInsights"
} elseif ($PSBoundParameters.ContainsKey("WorkspaceId")) {
    throw "WorkspaceId requires -SignInSource LogAnalytics."
}
foreach ($mod in $requiredModules) {
    if (-not (Get-Module -ListAvailable -Name $mod)) {
        Write-Host "Installing module $mod ..." -ForegroundColor Yellow
        Install-Module -Name $mod -Scope CurrentUser -Force -AllowClobber
    }
}

# ── 2. Connect to Microsoft Graph ─────────────────────────────────────────
$connectParams = @{}
if ($TenantId) { $connectParams["TenantId"] = $TenantId }

switch ($AuthMethod) {
    "Interactive" {
        $connectParams["Scopes"] = @("Application.Read.All", "Directory.Read.All", "AuditLog.Read.All")
    }
    "DeviceCode" {
        $connectParams["Scopes"]        = @("Application.Read.All", "Directory.Read.All", "AuditLog.Read.All")
        $connectParams["UseDeviceCode"] = $true
        # WAM can interfere with DeviceCode token caching on Windows; disable it for this flow
        Set-MgGraphOption -DisableLoginByWAM $true
    }
    "ClientSecret" {
        if (-not $ClientId)     { throw "ClientId is required for ClientSecret authentication." }
        if (-not $ClientSecret) { throw "ClientSecret is required for ClientSecret authentication." }
        if (-not $TenantId)     { throw "TenantId is required for ClientSecret authentication." }
        $credential = [System.Management.Automation.PSCredential]::new($ClientId, $ClientSecret)
        $connectParams["ClientSecretCredential"] = $credential
    }
    "Certificate" {
        if (-not $ClientId)              { throw "ClientId is required for Certificate authentication." }
        if (-not $CertificateThumbprint) { throw "CertificateThumbprint is required for Certificate authentication." }
        if (-not $TenantId)              { throw "TenantId is required for Certificate authentication." }
        $connectParams["ClientId"]             = $ClientId
        $connectParams["CertificateThumbprint"] = $CertificateThumbprint
    }
    "ManagedIdentity" {
        $connectParams["Identity"] = $true
        if ($ClientId) { $connectParams["ClientId"] = $ClientId }
    }
}

Write-Host "Connecting to Microsoft Graph ($AuthMethod)..." -ForegroundColor Cyan
Connect-MgGraph @connectParams -NoWelcome
Write-Host "Connected." -ForegroundColor Green

# ── 3. Build a lookup table: Graph permission ID → friendly name + type ───
Write-Host "Loading Microsoft Graph service principal permission catalogue..." -ForegroundColor Cyan

# The well-known appId for Microsoft Graph
$graphAppId = "00000003-0000-0000-c000-000000000000"
$graphSp = Get-MgServicePrincipal -Filter "appId eq '$graphAppId'" -Property Id, AppRoles, Oauth2PermissionScopes

$permissionLookup = @{}

# Application permissions (appRoles)
foreach ($role in $graphSp.AppRoles) {
    $permissionLookup[$role.Id] = @{
        Name = $role.Value
        Type = "Application"
        Description = $role.DisplayName
    }
}

# Delegated permissions (oauth2PermissionScopes)
foreach ($scope in $graphSp.Oauth2PermissionScopes) {
    $permissionLookup[$scope.Id] = @{
        Name  = $scope.Value
        Type  = "Delegated"
        Description = $scope.AdminConsentDisplayName
    }
}

Write-Host "Loaded $($permissionLookup.Count) Graph permission definitions." -ForegroundColor Green

# ── 4. Retrieve all app registrations ─────────────────────────────────────
Write-Host "Retrieving app registrations..." -ForegroundColor Cyan
$apps = @(Get-MgApplication -All -Property Id, AppId, DisplayName, RequiredResourceAccess, SignInAudience, CreatedDateTime)

Write-Host "Found $($apps.Count) app registrations." -ForegroundColor Green

function Get-ActivityPage {
    param([string]$Uri)

    $page = Invoke-MgGraphRequest -Method GET -Uri $Uri -OutputType Hashtable
    if ($null -eq $page -or $null -eq $page["value"]) {
        throw "Graph returned no results collection."
    }
    $page
}

function Get-SignInOutcome {
    param([string]$Result)

    if ($Result -in "0", "Success") { return "Success" }
    if ($Result -in "Failure", "Failed" -or $Result -match '^[1-9]\d*$') { return "Failed" }
    "Unknown"
}

function Get-LatestGraphSignIn {
    param([string]$Filter, [string]$Category)

    $uri = "https://graph.microsoft.com/beta/auditLogs/signIns?`$filter=$([Uri]::EscapeDataString($Filter))&`$orderby=createdDateTime%20desc&`$top=1"
    Write-Host "  $Category... " -NoNewline
    $queryTimer = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        $page = Get-ActivityPage -Uri $uri
    } finally {
        $queryTimer.Stop()
        Write-Host "$($queryTimer.ElapsedMilliseconds) ms"
    }
    if (-not $page["value"].Count) { return }
    $event = $page["value"][0]
    if (-not $event["createdDateTime"]) { throw "Sign-in has no timestamp." }
    $code = if ($event["status"]) { $event["status"]["errorCode"] }
    @{ Time = [DateTimeOffset]$event["createdDateTime"]; Outcome = Get-SignInOutcome $code }
}

function Get-AzureLoginParameters {
    param([guid]$DirectoryId)

    $azParams = @{ Tenant = $DirectoryId.ToString(); Scope = "Process"; SkipContextPopulation = $true }
    switch ($AuthMethod) {
        "DeviceCode" { $azParams.UseDeviceAuthentication = $true }
        "ClientSecret" {
            $azParams.ServicePrincipal = $true
            $azParams.Credential = $credential
        }
        "Certificate" {
            $azParams.ServicePrincipal = $true
            $azParams.ApplicationId = $ClientId
            $azParams.CertificateThumbprint = $CertificateThumbprint
        }
        "ManagedIdentity" {
            $azParams.Identity = $true
            if ($ClientId) { $azParams.AccountId = $ClientId }
        }
    }
    $azParams
}

function New-WorkspaceQuery {
    param([string]$Table, [guid]$DirectoryId)

    # The Microsoft service principal table has ResultSignature but no ResultType
    # or AADTenantId. TenantId in these tables is the workspace ID.
    @"
$Table
| where TimeGenerated between (datetime($logStartUtc) .. datetime($logEndUtc))
| where column_ifexists("AADTenantId", "$DirectoryId") =~ "$DirectoryId"
| where "$Table" != "SigninLogs" or column_ifexists("IsInteractive", true)
| project EventTime = coalesce(CreatedDateTime, TimeGenerated),
          Result = coalesce(column_ifexists("ResultType", ""), ResultSignature),
          AppId, ServicePrincipalId, ResourceIdentity, ResourceServicePrincipalId,
          TargetId = column_ifexists("ResourceId", "")
| where EventTime between (datetime($logStartUtc) .. datetime($logEndUtc))
| summarize arg_max(EventTime, Result) by AppId, ServicePrincipalId, ResourceIdentity, ResourceServicePrincipalId, TargetId
| mv-expand MatchId = pack_array(AppId, ServicePrincipalId, ResourceIdentity, ResourceServicePrincipalId, TargetId) to typeof(string)
| where isnotempty(MatchId)
| summarize arg_max(EventTime, Result) by MatchId
| project MatchId, SignInUtc = strcat(format_datetime(EventTime, 'yyyy-MM-dd HH:mm:ss.fffffff'), 'Z'), Result
"@
}

# A thread job would still share Graph's Azure.Core assembly. Keep Az and its
# profile in one child process for the entire set of workspace queries.
$workspaceWorker = {
    param($AzParams, $WorkspaceId, $Queries)

    $ErrorActionPreference = "Stop"
    $azProfile = Connect-AzAccount @AzParams
    if (-not $azProfile) { throw "Azure sign-in returned no profile. Retry with -AuthMethod DeviceCode for interactive access." }
    foreach ($table in $Queries.Keys) {
        Write-Host "Querying $table... " -NoNewline
        $timer = [System.Diagnostics.Stopwatch]::StartNew()
        try {
            $response = Invoke-AzOperationalInsightsQuery -WorkspaceId $WorkspaceId -Query $Queries[$table] -DefaultProfile $azProfile
            if ($response.Error) { throw "$($response.Error.Code): $($response.Error.Message)" }
            if ($null -eq $response.Results) { throw "No results collection returned." }
            [PSCustomObject]@{ Table = $table; Rows = @($response.Results); Failure = $null }
        } catch {
            [PSCustomObject]@{ Table = $table; Rows = @(); Failure = $_.Exception.Message }
        } finally {
            $timer.Stop()
            Write-Host "$($timer.ElapsedMilliseconds) ms"
        }
    }
}

$incompleteSources = [System.Collections.Generic.List[string]]::new()
$summaryByAppId = @{}
$principalByAppId = @{}
$workspaceSignIns = @{}
$incompleteCategories = @{}
$logEnd = [DateTime]::UtcNow
$logStartUtc = $logEnd.AddDays(-30).ToString("s") + "Z"
$logEndUtc = $logEnd.ToString("s") + "Z"
$categories = [ordered]@{
    interactiveUser    = "Interactive user"
    nonInteractiveUser = "Non-interactive user"
    servicePrincipal   = "Service principal"
    managedIdentity    = "Managed identity"
}

if ($apps.Count) {
    Write-Host "Retrieving service principal activity summary..." -ForegroundColor Cyan
    $summaryUri = "https://graph.microsoft.com/beta/reports/servicePrincipalSignInActivities"
    try {
        while ($summaryUri) {
            $page = Get-ActivityPage -Uri $summaryUri
            foreach ($activity in $page["value"]) {
                $id = $activity["appId"]
                $lastSignIn = $activity["lastSignInActivity"]
                if ($id -and $lastSignIn -and $lastSignIn["lastSignInDateTime"]) {
                    $time = [DateTimeOffset]$lastSignIn["lastSignInDateTime"]
                    if ($time -gt $summaryByAppId[$id]) { $summaryByAppId[$id] = $time }
                }
            }
            $summaryUri = $page["@odata.nextLink"]
        }
    } catch {
        $incompleteSources.Add("Activity summary")
        Write-Warning "Incomplete activity summary. $($_.Exception.Message)"
    }

    # Object IDs in sign-in logs refer to service principals, not registration objects.
    try {
        Get-MgServicePrincipal -All -Property Id, AppId | ForEach-Object {
            if ($_.AppId) { $principalByAppId[$_.AppId] = $_.Id }
        }
    } catch {
        $incompleteSources.Add("Service principal mapping")
        Write-Warning "Service principal mapping incomplete; using available app IDs. $($_.Exception.Message)"
    }

    if ($useWorkspace) {
        $tables = [ordered]@{
            SigninLogs                          = "interactiveUser"
            AADNonInteractiveUserSignInLogs     = "nonInteractiveUser"
            AADServicePrincipalSignInLogs       = "servicePrincipal"
            MicrosoftServicePrincipalSignInLogs = "servicePrincipal"
            AADManagedIdentitySignInLogs        = "managedIdentity"
        }
        $appByIdentifier = @{}
        foreach ($app in $apps) {
            $appByIdentifier[$app.AppId] = $app.AppId
            $principalId = $principalByAppId[$app.AppId]
            if ($principalId) { $appByIdentifier[$principalId] = $app.AppId }
        }

        try {
            $directoryId = [guid](Get-MgContext).TenantId
            $azParams = Get-AzureLoginParameters -DirectoryId $directoryId
            $queriesByTable = [ordered]@{}
            foreach ($table in $tables.Keys) {
                $queriesByTable[$table] = New-WorkspaceQuery -Table $table -DirectoryId $directoryId
            }
            Write-Host "Connecting to Azure in a separate PowerShell process ($AuthMethod)..." -ForegroundColor Cyan
            $job = Start-Job -ScriptBlock $workspaceWorker -ArgumentList $azParams, $WorkspaceId, $queriesByTable
            $results = Receive-Job -Job $job -Wait -AutoRemoveJob -ErrorAction Stop
        } catch {
            Disconnect-MgGraph | Out-Null
            throw
        }
        foreach ($result in $results) {
            $table = $result.Table
            $type = $tables[$table]
            try {
                if ($result.Failure) { throw $result.Failure }
                foreach ($row in $result.Rows) {
                    $matchedApp = $appByIdentifier[$row.MatchId]
                    if ($matchedApp) {
                        $key = "$matchedApp/$type"
                        $time = [DateTimeOffset]$row.SignInUtc
                        if (-not $workspaceSignIns[$key] -or $time -gt $workspaceSignIns[$key].Time) {
                            $workspaceSignIns[$key] = @{ Time = $time; Outcome = Get-SignInOutcome $row.Result }
                        }
                    }
                }
            } catch {
                $incompleteSources.Add($table)
                $incompleteCategories[$type] = $true
                Write-Warning "Incomplete Log Analytics data for ${table}: $($_.Exception.Message)"
            }
        }
    }
}

# ── 5. Build report data ──────────────────────────────────────────────────
$reportRows = [System.Collections.Generic.List[PSObject]]::new()
$mappingIncomplete = $incompleteSources.Contains("Service principal mapping")
if ($useWorkspace -and $apps.Count) {
    Write-Host "Bypassing Graph sign-in log queries; mapping Log Analytics results to $($apps.Count) app registrations..." -ForegroundColor Cyan
    $mappingTimer = [System.Diagnostics.Stopwatch]::StartNew()
}

foreach ($app in $apps) {
    $appTimer = [System.Diagnostics.Stopwatch]::StartNew()
    $appId = $app.AppId
    if (-not $useWorkspace) {
        $principalId = $principalByAppId[$appId]
        $appFilter = "appId eq '$appId' or resourceId eq '$appId'"
        if ($principalId) {
            $appFilter += " or servicePrincipalId eq '$principalId' or resourceServicePrincipalId eq '$principalId'"
        }
    }

    $progressLabel = "[$($reportRows.Count + 1)/$($apps.Count)] $($app.DisplayName) ($appId)"
    if (-not $useWorkspace) {
        Write-Host "$progressLabel - checking sign-ins..." -ForegroundColor Cyan
    }
    $latest = $summaryByAppId[$appId]
    $signIns = @{}
    $logsIncomplete = $mappingIncomplete -or $incompleteCategories.Count
    foreach ($type in $categories.Keys) {
        $category = $categories[$type]
        try {
            if ($useWorkspace) {
                $signIn = $workspaceSignIns["$appId/$type"]
            } else {
                $filter = "($appFilter) and createdDateTime ge $logStartUtc and createdDateTime le $logEndUtc and signInEventTypes/any(t: t eq '$type')"
                $signIn = Get-LatestGraphSignIn -Filter $filter -Category $category
            }
            if (-not $signIn) {
                $signIns[$type] = if ($mappingIncomplete -or $incompleteCategories[$type]) { "Unavailable" } else { "None reported" }
                continue
            }
            $time = $signIn.Time
            if ($time -gt $latest) { $latest = $time }
            $signIns[$type] = $time.UtcDateTime.ToString("yyyy-MM-dd") + " ($($signIn.Outcome))"
        } catch {
            $signIns[$type] = "Unavailable"
            $logsIncomplete = $true
            if (-not $incompleteSources.Contains($category)) { $incompleteSources.Add($category) }
            Write-Warning "Incomplete $category sign-ins for $appId. $($_.Exception.Message)"
        }
    }
    # Filter to Microsoft Graph resource access entries only
    $graphAccess = $app.RequiredResourceAccess | Where-Object { $_.ResourceAppId -eq $graphAppId }

    $delegated    = [System.Collections.Generic.List[string]]::new()
    $appRoles     = [System.Collections.Generic.List[string]]::new()

    foreach ($resource in $graphAccess) {
        foreach ($access in $resource.ResourceAccess) {
            $id = $access.Id
            if ($permissionLookup.ContainsKey($id)) {
                $entry = $permissionLookup[$id]
                if ($entry.Type -eq "Delegated") {
                    $delegated.Add($entry.Name)
                } else {
                    $appRoles.Add($entry.Name)
                }
            } else {
                # Fallback: show the raw ID when the catalogue doesn't contain it
                if ($access.Type -eq "Scope") {
                    $delegated.Add("Unknown ($id)")
                } else {
                    $appRoles.Add("Unknown ($id)")
                }
            }
        }
    }

    $reportRows.Add([PSCustomObject]@{
        DisplayName        = $app.DisplayName
        AppId              = $app.AppId
        SignInAudience     = $app.SignInAudience
        Created            = if ($app.CreatedDateTime) { $app.CreatedDateTime.ToString("yyyy-MM-dd") } else { "N/A" }
        LastActivity       = if ($latest) {
            $latest.UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss 'UTC'")
        } elseif ($logsIncomplete -or $incompleteSources.Contains("Activity summary")) { "Unavailable" } else { "No activity reported" }
        SignIns            = $signIns
        DelegatedPerms     = ($delegated | Sort-Object) -join ", "
        ApplicationPerms   = ($appRoles  | Sort-Object) -join ", "
        DelegatedCount     = $delegated.Count
        ApplicationCount   = $appRoles.Count
    })
    $appTimer.Stop()
    if (-not $useWorkspace) {
        Write-Host "$progressLabel - total: $($appTimer.ElapsedMilliseconds) ms" -ForegroundColor Cyan
    }
}
if ($useWorkspace -and $apps.Count) {
    $mappingTimer.Stop()
    Write-Host "Mapped Log Analytics results in $($mappingTimer.ElapsedMilliseconds) ms." -ForegroundColor Cyan
}

$reportRows = @($reportRows | Sort-Object DisplayName)

# ── 6. Generate HTML ──────────────────────────────────────────────────────
$totalApps       = $reportRows.Count
$appsWithAppPerms = @($reportRows | Where-Object { $_.ApplicationCount -gt 0 }).Count
$timestamp        = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
$sourceLabel = if ($useWorkspace) { "Azure Log Analytics (exported events only)" } else { "Microsoft Graph" }
$coverageWarning = if ($incompleteSources.Count) {
    "<p class='subtitle'><strong>Incomplete coverage: $($incompleteSources -join ', ').</strong> Dates reflect available evidence only and may be older than the latest sign-in.</p>"
}

$html = @"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>App Registration &ndash; Graph Permissions Report</title>
<style>
    :root {
        --bg: #f4f6f9;
        --card-bg: #ffffff;
        --accent: #0078d4;
        --accent-light: #deecf9;
        --text: #333;
        --text-light: #666;
        --border: #e1e4e8;
        --danger: #d13438;
        --danger-light: #fde7e9;
    }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
        font-family: 'Segoe UI', system-ui, -apple-system, sans-serif;
        background: var(--bg); color: var(--text); padding: 24px;
    }
    h1 { font-size: 1.6rem; color: var(--accent); margin-bottom: 4px; }
    .subtitle { color: var(--text-light); font-size: 0.85rem; margin-bottom: 20px; }
    .summary {
        display: flex; gap: 16px; margin-bottom: 20px; flex-wrap: wrap;
    }
    .summary .card {
        background: var(--card-bg); border: 1px solid var(--border);
        border-radius: 8px; padding: 16px 24px; min-width: 180px;
    }
    .summary .card .number { font-size: 1.8rem; font-weight: 700; color: var(--accent); }
    .summary .card .label  { font-size: 0.8rem; color: var(--text-light); }
    .search-box {
        margin-bottom: 16px;
    }
    .search-box input {
        width: 100%; max-width: 420px; padding: 10px 14px;
        border: 1px solid var(--border); border-radius: 6px;
        font-size: 0.9rem; outline: none;
    }
    .search-box input:focus { border-color: var(--accent); box-shadow: 0 0 0 2px var(--accent-light); }
    table {
        width: 100%; border-collapse: collapse; background: var(--card-bg);
        border: 1px solid var(--border); border-radius: 8px;
        overflow: hidden; font-size: 0.85rem;
    }
    thead th {
        background: var(--accent); color: #fff; padding: 12px 14px;
        text-align: left; position: sticky; top: 0; cursor: pointer;
        user-select: none; white-space: nowrap;
    }
    thead th:hover { background: #106ebe; }
    thead th .sort-arrow { margin-left: 4px; font-size: 0.7rem; }
    tbody tr { border-bottom: 1px solid var(--border); }
    tbody tr:hover { background: var(--accent-light); }
    tbody td { padding: 10px 14px; vertical-align: top; }
    .perm-tag {
        display: inline-block; padding: 2px 8px; margin: 2px;
        border-radius: 4px; font-size: 0.78rem; white-space: nowrap;
    }
    .perm-delegated { background: #e6f7ee; color: #1a7f37; }
    .perm-application { background: var(--danger-light); color: var(--danger); }
    .perm-none { color: #999; font-style: italic; }
    .badge {
        display: inline-block; padding: 1px 7px; border-radius: 10px;
        font-size: 0.75rem; font-weight: 600; margin-left: 6px;
    }
    .badge-app  { background: var(--danger-light); color: var(--danger); }
    .badge-del  { background: #e6f7ee; color: #1a7f37; }
    footer { margin-top: 24px; color: var(--text-light); font-size: 0.75rem; text-align: center; }
</style>
</head>
<body>

<h1>&#x1F4CB; App Registration &ndash; Graph Permissions Report</h1>
<p class="subtitle">Generated $timestamp</p>
<p class="subtitle">Last Activity combines the Graph beta summary and sign-in logs for clients and target APIs in this tenant, including failed or incomplete attempts.
Each sign-in column shows the latest attempt's UTC date and outcome from $sourceLabel ($logStartUtc to $logEndUtc).
Unknown means the outcome was missing or unrecognized. None reported does not mean never used.</p>
$coverageWarning

<div class="summary">
    <div class="card"><div class="number">$totalApps</div><div class="label">Total App Registrations</div></div>
    <div class="card"><div class="number">$appsWithAppPerms</div><div class="label">Apps with Application Permissions</div></div>
</div>

<div class="search-box">
    <input type="text" id="search" placeholder="Filter by app name, permission, or App ID..." />
</div>

<table id="reportTable">
<thead>
<tr>
    <th onclick="sortTable(0)">App Name <span class="sort-arrow">&#x25B2;&#x25BC;</span></th>
    <th onclick="sortTable(1)">App (Client) ID <span class="sort-arrow">&#x25B2;&#x25BC;</span></th>
    <th onclick="sortTable(2)">Audience <span class="sort-arrow">&#x25B2;&#x25BC;</span></th>
    <th onclick="sortTable(3)">Created <span class="sort-arrow">&#x25B2;&#x25BC;</span></th>
    <th onclick="sortTable(4)">Last Activity (UTC) <span class="sort-arrow">&#x25B2;&#x25BC;</span></th>
    <th onclick="sortTable(5)">Interactive user <span class="sort-arrow">&#x25B2;&#x25BC;</span></th>
    <th onclick="sortTable(6)">Non-interactive user <span class="sort-arrow">&#x25B2;&#x25BC;</span></th>
    <th onclick="sortTable(7)">Service principal <span class="sort-arrow">&#x25B2;&#x25BC;</span></th>
    <th onclick="sortTable(8)">Managed identity <span class="sort-arrow">&#x25B2;&#x25BC;</span></th>
    <th onclick="sortTable(9)">Delegated Permissions <span class="sort-arrow">&#x25B2;&#x25BC;</span></th>
    <th onclick="sortTable(10)">Application Permissions <span class="sort-arrow">&#x25B2;&#x25BC;</span></th>
</tr>
</thead>
<tbody>
"@

foreach ($row in $reportRows) {
    $nameHtml = [System.Net.WebUtility]::HtmlEncode($row.DisplayName)
    $appIdHtml = [System.Net.WebUtility]::HtmlEncode($row.AppId)
    $audienceHtml = [System.Net.WebUtility]::HtmlEncode($row.SignInAudience)

    # Build permission tag HTML
    if ($row.DelegatedPerms) {
        $delHtml = ($row.DelegatedPerms -split ", " | ForEach-Object {
            "<span class='perm-tag perm-delegated'>$([System.Net.WebUtility]::HtmlEncode($_))</span>"
        }) -join " "
    } else {
        $delHtml = "<span class='perm-none'>None</span>"
    }

    if ($row.ApplicationPerms) {
        $appHtml = ($row.ApplicationPerms -split ", " | ForEach-Object {
            "<span class='perm-tag perm-application'>$([System.Net.WebUtility]::HtmlEncode($_))</span>"
        }) -join " "
    } else {
        $appHtml = "<span class='perm-none'>None</span>"
    }

    # Count badges
    $badges = ""
    if ($row.DelegatedCount -gt 0)   { $badges += "<span class='badge badge-del'>$($row.DelegatedCount) delegated</span>" }
    if ($row.ApplicationCount -gt 0) { $badges += "<span class='badge badge-app'>$($row.ApplicationCount) application</span>" }

    $html += @"

<tr>
    <td><strong>$nameHtml</strong>$badges</td>
    <td style="font-family:monospace;font-size:0.8rem;">$appIdHtml</td>
    <td>$audienceHtml</td>
    <td>$($row.Created)</td>
    <td>$($row.LastActivity)</td>
    <td>$($row.SignIns.interactiveUser)</td>
    <td>$($row.SignIns.nonInteractiveUser)</td>
    <td>$($row.SignIns.servicePrincipal)</td>
    <td>$($row.SignIns.managedIdentity)</td>
    <td>$delHtml</td>
    <td>$appHtml</td>
</tr>
"@
}

$html += @"

</tbody>
</table>

<footer>Registrations and activity summary: Microsoft Graph &bull; Sign-ins: $sourceLabel &bull; Report generated by Get-AppRegistrationReport.ps1</footer>

<script>
// Live search / filter
document.getElementById('search').addEventListener('input', function () {
    const q = this.value.toLowerCase();
    document.querySelectorAll('#reportTable tbody tr').forEach(tr => {
        tr.style.display = tr.textContent.toLowerCase().includes(q) ? '' : 'none';
    });
});

// Column sort
let sortDir = {};
function sortTable(col) {
    const table = document.getElementById('reportTable');
    const tbody = table.querySelector('tbody');
    const rows = Array.from(tbody.querySelectorAll('tr'));
    sortDir[col] = !sortDir[col];
    rows.sort((a, b) => {
        const at = a.children[col].textContent.trim().toLowerCase();
        const bt = b.children[col].textContent.trim().toLowerCase();
        return sortDir[col] ? at.localeCompare(bt) : bt.localeCompare(at);
    });
    rows.forEach(r => tbody.appendChild(r));
}
</script>
</body>
</html>
"@

# ── 7. Write report ───────────────────────────────────────────────────────
$html | Out-File -FilePath $OutputPath -Encoding utf8
Write-Host "`nReport saved to: $OutputPath" -ForegroundColor Green
Write-Host "Open it in a browser to view." -ForegroundColor Cyan

# ── 8. Disconnect ─────────────────────────────────────────────────────────
Disconnect-MgGraph | Out-Null
Write-Host "Disconnected from Microsoft Graph." -ForegroundColor Gray
