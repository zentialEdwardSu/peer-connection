param(
  [Parameter(Mandatory = $true)][string]$Javac,
  [Parameter(Mandatory = $true)][string]$Classpath,
  [Parameter(Mandatory = $true)][string]$Directory
)

$ErrorActionPreference = 'Stop'
$destination = (New-Item -Path $Directory -ItemType Directory -Force).FullName
$prefix = @'
import com.betterhv.transport.core.*;
import com.betterhv.transport.core.session.*;
import com.betterhv.transport.core.wire.*;
import kotlinx.coroutines.CoroutineScope;
import java.util.List;
import java.util.function.Function;
'@
$positive = Join-Path $destination 'RuntimeFactory.java'
@"
$prefix
final class RuntimeFactory {
  static <F> void create(CoroutineScope scope, WireCodec<F> codec, TransportHost<F> host) {
    var runtime = new TransportRuntime(new TransportConfig(), "service", "codec", new UpgradeOptions());
    runtime.newClient(scope, codec, "client", "Client", new CommandRegistry<F>(), false);
    runtime.newServer(scope, codec, host, 0, 0, false);
  }
}
"@ | Set-Content -LiteralPath $positive -Encoding utf8
$compile = @('--release', '17', '-cp', $Classpath, '-d', $destination, '-XDrawDiagnostics')
& $Javac @compile $positive
if ($LASTEXITCODE -ne 0) { throw 'Public runtime factories did not compile from Java' }

$suffix = 'com_betterhv_peertransport_transport_core'
$checks = @(
  @{ Name = 'PeerInstall'
     Code = 'connection.installUpgrade$' + $suffix + '(admission, message -> kotlin.Unit.INSTANCE, () -> kotlin.Unit.INSTANCE);'
     Diagnostic = 'installUpgrade' },
  @{ Name = 'ClientInstall'; Code = 'client.installRuntime$' + $suffix + '(profile, new TransportConfig());'
     Diagnostic = 'installRuntime' },
  @{ Name = 'ServerInstall'; Code = 'server.installRuntime$' + $suffix + '(profile);'
     Diagnostic = 'installRuntime' },
  @{ Name = 'ClientRegistered'; Code = 'clientHandshake.completeRegistered$' + $suffix + '(List.of(), profile);'
     Diagnostic = 'completeRegistered' },
  @{ Name = 'ServerRegistered'; Code = 'serverHandshake.acceptRegistered$' + $suffix + '(List.of(), null, null, profile);'
     Diagnostic = 'acceptRegistered' },
  @{ Name = 'ProfileConstructor'; Code = 'new UpgradeProfile("s", "c", new UpgradeOptions());'
     Diagnostic = 'UpgradeProfile' },
  @{ Name = 'ProfileFactory'; Code = 'UpgradeProfile.Companion.create$' + $suffix + '("s", "c", new UpgradeOptions());'
     Diagnostic = 'create' }
)
foreach ($check in $checks) {
  $source = Join-Path $destination "$($check.Name).java"
  @"
$prefix
final class $($check.Name) {
  static void attempt(PeerConnection<?> connection, TransportClient<?> client, TransportServer<?> server,
      ClientHandshake clientHandshake, ServerHandshake serverHandshake, UpgradeAdmission admission,
      UpgradeProfile profile) {
    $($check.Code)
  }
}
"@ | Set-Content -LiteralPath $source -Encoding utf8
  $diagnostics = & $Javac @compile $source 2>&1
  $outcome = $LASTEXITCODE
  $diagnostics | Set-Content -LiteralPath (Join-Path $destination "$($check.Name).txt") -Encoding utf8
  if ($outcome -eq 0 -or "$diagnostics" -notmatch "compiler.err.*$($check.Diagnostic)" -or
      "$diagnostics" -notmatch '\b1 error\b') {
    throw "Java visibility check failed for $($check.Name): $diagnostics"
  }
  "Java surface PASS $($check.Name)"
}
"Java surface PASS RuntimeFactory"
