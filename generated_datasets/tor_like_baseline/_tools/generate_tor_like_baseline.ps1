Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$OutputRoot = 'C:\D\gradproject\generated_datasets\tor_like_baseline'
$ScriptGeneratedAt = Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz'

$ScenarioDefinitions = @(
    [ordered]@{
        name = 'browsing_heavy'
        seed = 1401
        total_sessions = 400
        shares = [ordered]@{
            browsing = 0.75
            hidden_service = 0.15
            maintenance = 0.10
        }
    },
    [ordered]@{
        name = 'hidden_service_heavy'
        seed = 1402
        total_sessions = 400
        shares = [ordered]@{
            browsing = 0.35
            hidden_service = 0.55
            maintenance = 0.10
        }
    },
    [ordered]@{
        name = 'mixed'
        seed = 1403
        total_sessions = 400
        shares = [ordered]@{
            browsing = 0.55
            hidden_service = 0.30
            maintenance = 0.15
        }
    }
)

$TopologyDefinition = [ordered]@{
    clients = 48
    guards = 8
    middles = 10
    exits = 6
    directories = 4
    hidden_services = 8
    web_servers = 12
    virtual_minutes = 60
}

function New-NodePool {
    param(
        [string]$Prefix,
        [string]$Role,
        [int]$Count,
        [int[]]$IpPrefix,
        [byte]$MacCategory
    )

    $pool = [System.Collections.Generic.List[object]]::new()
    for ($index = 1; $index -le $Count; $index++) {
        $octet3 = $IpPrefix[2]
        $octet4 = $index
        if ($index -gt 254) {
            $octet3 += [int](($index - 1) / 254)
            $octet4 = (($index - 1) % 254) + 1
        }

        $mac = [byte[]]::new(6)
        $mac[0] = 0x02
        $mac[1] = $MacCategory
        $mac[2] = [byte]($IpPrefix[1] -band 0xFF)
        $mac[3] = [byte]($IpPrefix[2] -band 0xFF)
        $mac[4] = [byte](($index -shr 8) -band 0xFF)
        $mac[5] = [byte]($index -band 0xFF)

        $pool.Add([ordered]@{
            id = ('{0}-{1:D3}' -f $Prefix, $index)
            role = $Role
            ip = ('{0}.{1}.{2}.{3}' -f $IpPrefix[0], $IpPrefix[1], $octet3, $octet4)
            mac = $mac
        })
    }

    return $pool
}

function New-Topology {
    return [ordered]@{
        clients = New-NodePool -Prefix 'client' -Role 'client' -Count $TopologyDefinition.clients -IpPrefix @(10, 10, 0) -MacCategory 0x10
        guards = New-NodePool -Prefix 'guard' -Role 'guard' -Count $TopologyDefinition.guards -IpPrefix @(10, 20, 0) -MacCategory 0x20
        middles = New-NodePool -Prefix 'middle' -Role 'middle' -Count $TopologyDefinition.middles -IpPrefix @(10, 20, 1) -MacCategory 0x21
        exits = New-NodePool -Prefix 'exit' -Role 'exit' -Count $TopologyDefinition.exits -IpPrefix @(10, 20, 2) -MacCategory 0x22
        directories = New-NodePool -Prefix 'directory' -Role 'directory' -Count $TopologyDefinition.directories -IpPrefix @(10, 30, 0) -MacCategory 0x30
        hidden_services = New-NodePool -Prefix 'hidden-service' -Role 'hidden_service' -Count $TopologyDefinition.hidden_services -IpPrefix @(10, 40, 0) -MacCategory 0x40
        web_servers = New-NodePool -Prefix 'web-server' -Role 'web_server' -Count $TopologyDefinition.web_servers -IpPrefix @(198, 18, 0) -MacCategory 0x50
    }
}

function Get-RandomUInt32 {
    param([System.Random]$Random)

    $buffer = [byte[]]::new(4)
    $Random.NextBytes($buffer)
    return [System.BitConverter]::ToUInt32($buffer, 0)
}

function Get-RandomPayload {
    param(
        [System.Random]$Random,
        [int]$Length,
        [ValidateSet('handshake', 'application')]
        [string]$TlsRecordType
    )

    $payload = [byte[]]::new($Length)
    if ($Length -gt 0) {
        $Random.NextBytes($payload)
    }

    if ($Length -ge 5) {
        $payload[0] = if ($TlsRecordType -eq 'handshake') { 0x16 } else { 0x17 }
        $payload[1] = 0x03
        $payload[2] = 0x03
        $recordLength = [Math]::Max(0, $Length - 5)
        $payload[3] = [byte](($recordLength -shr 8) -band 0xFF)
        $payload[4] = [byte]($recordLength -band 0xFF)
    }

    return ,$payload
}

function Get-Checksum {
    param([byte[]]$Bytes)

    $sum = [uint64]0
    $length = $Bytes.Length
    for ($offset = 0; $offset -lt $length; $offset += 2) {
        $high = [uint16]$Bytes[$offset]
        $low = if ($offset + 1 -lt $length) { [uint16]$Bytes[$offset + 1] } else { 0 }
        $sum += (($high -shl 8) -bor $low)
        while ($sum -gt 0xFFFF) {
            $sum = ($sum -band 0xFFFF) + ($sum -shr 16)
        }
    }

    return [uint16]((-bnot [int]$sum) -band 0xFFFF)
}

function Convert-IpToBytes {
    param([string]$IpAddress)

    $parts = $IpAddress.Split('.')
    if ($parts.Count -ne 4) {
        throw "Invalid IPv4 address: $IpAddress"
    }

    $bytes = [byte[]]::new(4)
    for ($index = 0; $index -lt 4; $index++) {
        $bytes[$index] = [byte][int]$parts[$index]
    }

    return ,$bytes
}

function Get-TcpFlagsBits {
    param([string]$Flags)

    switch ($Flags) {
        'S' { return 0x02 }
        'SA' { return 0x12 }
        'A' { return 0x10 }
        'PA' { return 0x18 }
        'FA' { return 0x11 }
        default { throw "Unsupported TCP flag pattern: $Flags" }
    }
}

function Get-TcpSequenceAdvance {
    param(
        [string]$Flags,
        [int]$PayloadLength
    )

    $advance = $PayloadLength
    if ($Flags.Contains('S')) {
        $advance += 1
    }
    if ($Flags.Contains('F')) {
        $advance += 1
    }

    return $advance
}

function New-TcpFrame {
    param(
        [hashtable]$SourceNode,
        [hashtable]$DestinationNode,
        [int]$SourcePort,
        [int]$DestinationPort,
        [uint32]$SequenceNumber,
        [uint32]$AcknowledgementNumber,
        [string]$Flags,
        [byte[]]$Payload
    )

    $srcIp = Convert-IpToBytes $SourceNode.ip
    $dstIp = Convert-IpToBytes $DestinationNode.ip
    $tcpFlags = Get-TcpFlagsBits $Flags

    $ipHeader = [byte[]]::new(20)
    $ipHeader[0] = 0x45
    $ipHeader[1] = 0x00
    $totalLength = 20 + 20 + $Payload.Length
    $ipHeader[2] = [byte](($totalLength -shr 8) -band 0xFF)
    $ipHeader[3] = [byte]($totalLength -band 0xFF)
    $identification = [uint16](($SequenceNumber + $AcknowledgementNumber) -band 0xFFFF)
    $ipHeader[4] = [byte](($identification -shr 8) -band 0xFF)
    $ipHeader[5] = [byte]($identification -band 0xFF)
    $ipHeader[6] = 0x40
    $ipHeader[7] = 0x00
    $ipHeader[8] = 64
    $ipHeader[9] = 6
    $ipHeader[10] = 0
    $ipHeader[11] = 0
    [System.Buffer]::BlockCopy($srcIp, 0, $ipHeader, 12, 4)
    [System.Buffer]::BlockCopy($dstIp, 0, $ipHeader, 16, 4)
    $ipChecksum = Get-Checksum $ipHeader
    $ipHeader[10] = [byte](($ipChecksum -shr 8) -band 0xFF)
    $ipHeader[11] = [byte]($ipChecksum -band 0xFF)

    $tcpHeader = [byte[]]::new(20)
    $tcpHeader[0] = [byte](($SourcePort -shr 8) -band 0xFF)
    $tcpHeader[1] = [byte]($SourcePort -band 0xFF)
    $tcpHeader[2] = [byte](($DestinationPort -shr 8) -band 0xFF)
    $tcpHeader[3] = [byte]($DestinationPort -band 0xFF)
    $seqBytes = [System.BitConverter]::GetBytes([uint32]$SequenceNumber)
    [array]::Reverse($seqBytes)
    [System.Buffer]::BlockCopy($seqBytes, 0, $tcpHeader, 4, 4)
    $ackBytes = [System.BitConverter]::GetBytes([uint32]$AcknowledgementNumber)
    [array]::Reverse($ackBytes)
    [System.Buffer]::BlockCopy($ackBytes, 0, $tcpHeader, 8, 4)
    $dataOffsetAndFlags = (5 -shl 12) -bor $tcpFlags
    $tcpHeader[12] = [byte](($dataOffsetAndFlags -shr 8) -band 0xFF)
    $tcpHeader[13] = [byte]($dataOffsetAndFlags -band 0xFF)
    $windowSize = [uint16]32768
    $tcpHeader[14] = [byte](($windowSize -shr 8) -band 0xFF)
    $tcpHeader[15] = [byte]($windowSize -band 0xFF)
    $tcpHeader[16] = 0
    $tcpHeader[17] = 0
    $tcpHeader[18] = 0
    $tcpHeader[19] = 0

    $pseudoHeader = [byte[]]::new(12 + $tcpHeader.Length + $Payload.Length)
    [System.Buffer]::BlockCopy($srcIp, 0, $pseudoHeader, 0, 4)
    [System.Buffer]::BlockCopy($dstIp, 0, $pseudoHeader, 4, 4)
    $pseudoHeader[8] = 0
    $pseudoHeader[9] = 6
    $tcpLength = $tcpHeader.Length + $Payload.Length
    $pseudoHeader[10] = [byte](($tcpLength -shr 8) -band 0xFF)
    $pseudoHeader[11] = [byte]($tcpLength -band 0xFF)
    [System.Buffer]::BlockCopy($tcpHeader, 0, $pseudoHeader, 12, $tcpHeader.Length)
    if ($Payload.Length -gt 0) {
        [System.Buffer]::BlockCopy($Payload, 0, $pseudoHeader, 12 + $tcpHeader.Length, $Payload.Length)
    }

    $tcpChecksum = Get-Checksum $pseudoHeader
    $tcpHeader[16] = [byte](($tcpChecksum -shr 8) -band 0xFF)
    $tcpHeader[17] = [byte]($tcpChecksum -band 0xFF)

    $frame = [byte[]]::new(14 + $ipHeader.Length + $tcpHeader.Length + $Payload.Length)
    [System.Buffer]::BlockCopy($DestinationNode.mac, 0, $frame, 0, 6)
    [System.Buffer]::BlockCopy($SourceNode.mac, 0, $frame, 6, 6)
    $frame[12] = 0x08
    $frame[13] = 0x00
    [System.Buffer]::BlockCopy($ipHeader, 0, $frame, 14, $ipHeader.Length)
    [System.Buffer]::BlockCopy($tcpHeader, 0, $frame, 14 + $ipHeader.Length, $tcpHeader.Length)
    if ($Payload.Length -gt 0) {
        [System.Buffer]::BlockCopy($Payload, 0, $frame, 14 + $ipHeader.Length + $tcpHeader.Length, $Payload.Length)
    }

    return ,$frame
}

function Get-MinuteWeightModel {
    $weights = [System.Collections.Generic.List[double]]::new()
    for ($minute = 0; $minute -lt 60; $minute++) {
        $peakA = [Math]::Exp(-([Math]::Pow($minute - 12, 2) / (2 * [Math]::Pow(5, 2))))
        $peakB = [Math]::Exp(-([Math]::Pow($minute - 28, 2) / (2 * [Math]::Pow(7, 2))))
        $peakC = [Math]::Exp(-([Math]::Pow($minute - 47, 2) / (2 * [Math]::Pow(6, 2))))
        $weights.Add(0.9 + (0.7 * $peakA) + (1.1 * $peakB) + (0.8 * $peakC))
    }

    $cumulative = [System.Collections.Generic.List[double]]::new()
    $running = 0.0
    foreach ($weight in $weights) {
        $running += $weight
        $cumulative.Add($running)
    }

    return [ordered]@{
        weights = $weights
        cumulative = $cumulative
        total = $running
    }
}

function Get-WeightedStartTimestamp {
    param(
        [System.Random]$Random,
        [hashtable]$WeightModel
    )

    $target = $Random.NextDouble() * $WeightModel.total
    $selectedMinute = 0
    for ($index = 0; $index -lt $WeightModel.cumulative.Count; $index++) {
        if ($target -le $WeightModel.cumulative[$index]) {
            $selectedMinute = $index
            break
        }
    }

    $base = $selectedMinute * 60000
    $jitter = $Random.Next(0, 60000)
    return $base + $jitter
}

function Get-RandomPort {
    param([System.Random]$Random)
    return $Random.Next(1024, 65535)
}

function Select-RandomNode {
    param(
        [System.Collections.Generic.List[object]]$Pool,
        [System.Random]$Random
    )

    return $Pool[$Random.Next(0, $Pool.Count)]
}

function Select-DistinctNode {
    param(
        [System.Collections.Generic.List[object]]$Pool,
        [System.Random]$Random,
        [string[]]$ExcludedIds
    )

    for ($attempt = 0; $attempt -lt 32; $attempt++) {
        $candidate = Select-RandomNode -Pool $Pool -Random $Random
        if ($ExcludedIds -notcontains $candidate.id) {
            return $candidate
        }
    }

    throw 'Unable to select a distinct node from pool.'
}

function Emit-TcpPacket {
    param(
        [ref]$Timestamp,
        [ref]$SourceSequence,
        [ref]$DestinationSequence,
        [ref]$FlowPacketCount,
        [ref]$FlowByteCount,
        [ref]$FlowStart,
        [ref]$FlowEnd,
        [string]$ScenarioName,
        [string]$SessionType,
        [string]$Phase,
        [string]$RouteId,
        [string]$CircuitId,
        [string]$ClientId,
        [string]$ServiceId,
        [hashtable]$SourceNode,
        [hashtable]$DestinationNode,
        [int]$SourcePort,
        [int]$DestinationPort,
        [bool]$FromSource,
        [string]$Flags,
        [byte[]]$Payload,
        [string]$PayloadKind,
        [int]$DelayMs
    )

    $Timestamp.Value += $DelayMs
    $eventTimestamp = [int][Math]::Round($Timestamp.Value)

    if ($FromSource) {
        $currentSource = $SourceNode
        $currentDestination = $DestinationNode
        $currentSourcePort = $SourcePort
        $currentDestinationPort = $DestinationPort
        $sequenceNumber = [uint32]$SourceSequence.Value
        $acknowledgementNumber = if ($Flags.Contains('A')) { [uint32]$DestinationSequence.Value } else { [uint32]0 }
    } else {
        $currentSource = $DestinationNode
        $currentDestination = $SourceNode
        $currentSourcePort = $DestinationPort
        $currentDestinationPort = $SourcePort
        $sequenceNumber = [uint32]$DestinationSequence.Value
        $acknowledgementNumber = [uint32]$SourceSequence.Value
    }

    $frame = New-TcpFrame `
        -SourceNode $currentSource `
        -DestinationNode $currentDestination `
        -SourcePort $currentSourcePort `
        -DestinationPort $currentDestinationPort `
        -SequenceNumber $sequenceNumber `
        -AcknowledgementNumber $acknowledgementNumber `
        -Flags $Flags `
        -Payload $Payload

    $script:PacketRecords.Add([ordered]@{
        scenario = $ScenarioName
        session_type = $SessionType
        phase = $Phase
        route_id = $RouteId
        circuit_id = $CircuitId
        client_id = $ClientId
        service_id = $ServiceId
        src_role = $currentSource.role
        dst_role = $currentDestination.role
        src_ip = $currentSource.ip
        src_port = $currentSourcePort
        dst_ip = $currentDestination.ip
        dst_port = $currentDestinationPort
        tcp_flags = $Flags
        payload_kind = $PayloadKind
        payload_len = $Payload.Length
        ts_ms = $eventTimestamp
        order = $script:PacketOrder
        frame = $frame
    })
    $script:PacketOrder += 1

    $FlowPacketCount.Value = [int]$FlowPacketCount.Value + 1
    $FlowByteCount.Value = [int]$FlowByteCount.Value + $frame.Length
    if ($null -eq $FlowStart.Value) {
        $FlowStart.Value = $eventTimestamp
    }
    $FlowEnd.Value = $eventTimestamp

    $advance = Get-TcpSequenceAdvance -Flags $Flags -PayloadLength $Payload.Length
    if ($FromSource) {
        $SourceSequence.Value = [uint32]((([uint64]$SourceSequence.Value + [uint64]$advance) -band 0xFFFFFFFF))
    } else {
        $DestinationSequence.Value = [uint32]((([uint64]$DestinationSequence.Value + [uint64]$advance) -band 0xFFFFFFFF))
    }
}

function Add-TcpFlow {
    param(
        [string]$ScenarioName,
        [string]$SessionType,
        [string]$Phase,
        [string]$RouteId,
        [string]$CircuitId,
        [string]$ClientId,
        [string]$ServiceId,
        [hashtable]$SourceNode,
        [hashtable]$DestinationNode,
        [int]$StartTimestampMs,
        [string]$Profile,
        [System.Random]$Random,
        [int]$FlowIndex
    )

    $sourcePort = Get-RandomPort $Random
    $destinationPort = switch ($DestinationNode.role) {
        'web_server' { 443 }
        'directory' { 9001 }
        'hidden_service' { 443 }
        default { 9001 + $Random.Next(0, 256) }
    }

    $timestamp = [double]$StartTimestampMs
    $sourceSequence = [uint32](Get-RandomUInt32 $Random)
    $destinationSequence = [uint32](Get-RandomUInt32 $Random)
    $flowPacketCount = 0
    $flowByteCount = 0
    $flowStart = $null
    $flowEnd = $null

    $emitCommon = @{
        Timestamp = ([ref]$timestamp)
        SourceSequence = ([ref]$sourceSequence)
        DestinationSequence = ([ref]$destinationSequence)
        FlowPacketCount = ([ref]$flowPacketCount)
        FlowByteCount = ([ref]$flowByteCount)
        FlowStart = ([ref]$flowStart)
        FlowEnd = ([ref]$flowEnd)
        ScenarioName = $ScenarioName
        SessionType = $SessionType
        Phase = $Phase
        RouteId = $RouteId
        CircuitId = $CircuitId
        ClientId = $ClientId
        ServiceId = $ServiceId
        SourceNode = $SourceNode
        DestinationNode = $DestinationNode
        SourcePort = $sourcePort
        DestinationPort = $destinationPort
    }

    Emit-TcpPacket @emitCommon -FromSource $true -Flags 'S' -Payload ([byte[]]::new(0)) -PayloadKind 'tcp_syn' -DelayMs $Random.Next(0, 4)
    Emit-TcpPacket @emitCommon -FromSource $false -Flags 'SA' -Payload ([byte[]]::new(0)) -PayloadKind 'tcp_syn_ack' -DelayMs $Random.Next(1, 9)
    Emit-TcpPacket @emitCommon -FromSource $true -Flags 'A' -Payload ([byte[]]::new(0)) -PayloadKind 'tcp_ack' -DelayMs $Random.Next(1, 6)

    switch ($Profile) {
        'relay' {
            Emit-TcpPacket @emitCommon -FromSource $true -Flags 'PA' -Payload (Get-RandomPayload -Random $Random -Length $Random.Next(180, 300) -TlsRecordType 'handshake') -PayloadKind 'tls_client_hello' -DelayMs $Random.Next(1, 12)
            Emit-TcpPacket @emitCommon -FromSource $false -Flags 'PA' -Payload (Get-RandomPayload -Random $Random -Length $Random.Next(220, 340) -TlsRecordType 'handshake') -PayloadKind 'tls_server_hello' -DelayMs $Random.Next(1, 12)

            $bursts = $Random.Next(4, 7)
            for ($burst = 0; $burst -lt $bursts; $burst++) {
                $fromSource = ($burst % 2 -eq 0)
                $kind = if ($fromSource) { 'encrypted_cell_uplink' } else { 'encrypted_cell_downlink' }
                Emit-TcpPacket @emitCommon -FromSource $fromSource -Flags 'PA' -Payload (Get-RandomPayload -Random $Random -Length $Random.Next(470, 620) -TlsRecordType 'application') -PayloadKind $kind -DelayMs $Random.Next(2, 22)
            }
        }
        'directory' {
            Emit-TcpPacket @emitCommon -FromSource $true -Flags 'PA' -Payload (Get-RandomPayload -Random $Random -Length $Random.Next(170, 280) -TlsRecordType 'handshake') -PayloadKind 'tls_client_hello' -DelayMs $Random.Next(1, 10)
            Emit-TcpPacket @emitCommon -FromSource $false -Flags 'PA' -Payload (Get-RandomPayload -Random $Random -Length $Random.Next(210, 320) -TlsRecordType 'handshake') -PayloadKind 'tls_server_hello' -DelayMs $Random.Next(1, 10)
            Emit-TcpPacket @emitCommon -FromSource $true -Flags 'PA' -Payload (Get-RandomPayload -Random $Random -Length $Random.Next(120, 240) -TlsRecordType 'application') -PayloadKind 'directory_request' -DelayMs $Random.Next(2, 18)
            $responseChunks = $Random.Next(2, 4)
            for ($chunk = 0; $chunk -lt $responseChunks; $chunk++) {
                Emit-TcpPacket @emitCommon -FromSource $false -Flags 'PA' -Payload (Get-RandomPayload -Random $Random -Length $Random.Next(600, 1100) -TlsRecordType 'application') -PayloadKind 'directory_response' -DelayMs $Random.Next(4, 30)
            }
        }
        'web' {
            Emit-TcpPacket @emitCommon -FromSource $true -Flags 'PA' -Payload (Get-RandomPayload -Random $Random -Length $Random.Next(220, 360) -TlsRecordType 'handshake') -PayloadKind 'tls_client_hello' -DelayMs $Random.Next(1, 12)
            Emit-TcpPacket @emitCommon -FromSource $false -Flags 'PA' -Payload (Get-RandomPayload -Random $Random -Length $Random.Next(260, 400) -TlsRecordType 'handshake') -PayloadKind 'tls_server_hello' -DelayMs $Random.Next(1, 12)
            Emit-TcpPacket @emitCommon -FromSource $true -Flags 'PA' -Payload (Get-RandomPayload -Random $Random -Length $Random.Next(160, 320) -TlsRecordType 'application') -PayloadKind 'http_request_tunnel' -DelayMs $Random.Next(2, 18)
            $responseBursts = $Random.Next(3, 7)
            for ($burst = 0; $burst -lt $responseBursts; $burst++) {
                Emit-TcpPacket @emitCommon -FromSource $false -Flags 'PA' -Payload (Get-RandomPayload -Random $Random -Length $Random.Next(700, 1400) -TlsRecordType 'application') -PayloadKind 'http_response_tunnel' -DelayMs $Random.Next(4, 35)
            }
            if ($Random.NextDouble() -lt 0.35) {
                Emit-TcpPacket @emitCommon -FromSource $true -Flags 'PA' -Payload (Get-RandomPayload -Random $Random -Length $Random.Next(140, 240) -TlsRecordType 'application') -PayloadKind 'http_followup_request' -DelayMs $Random.Next(10, 30)
                Emit-TcpPacket @emitCommon -FromSource $false -Flags 'PA' -Payload (Get-RandomPayload -Random $Random -Length $Random.Next(500, 1100) -TlsRecordType 'application') -PayloadKind 'http_followup_response' -DelayMs $Random.Next(5, 28)
            }
        }
        'hidden_app' {
            Emit-TcpPacket @emitCommon -FromSource $true -Flags 'PA' -Payload (Get-RandomPayload -Random $Random -Length $Random.Next(210, 330) -TlsRecordType 'handshake') -PayloadKind 'tls_client_hello' -DelayMs $Random.Next(1, 10)
            Emit-TcpPacket @emitCommon -FromSource $false -Flags 'PA' -Payload (Get-RandomPayload -Random $Random -Length $Random.Next(250, 360) -TlsRecordType 'handshake') -PayloadKind 'tls_server_hello' -DelayMs $Random.Next(1, 10)
            $bursts = $Random.Next(6, 11)
            for ($burst = 0; $burst -lt $bursts; $burst++) {
                $fromSource = ($burst % 2 -eq 0)
                $kind = if ($fromSource) { 'hidden_service_request' } else { 'hidden_service_response' }
                Emit-TcpPacket @emitCommon -FromSource $fromSource -Flags 'PA' -Payload (Get-RandomPayload -Random $Random -Length $Random.Next(440, 920) -TlsRecordType 'application') -PayloadKind $kind -DelayMs $Random.Next(3, 24)
            }
        }
        'keepalive' {
            Emit-TcpPacket @emitCommon -FromSource $true -Flags 'PA' -Payload (Get-RandomPayload -Random $Random -Length $Random.Next(80, 140) -TlsRecordType 'handshake') -PayloadKind 'tls_client_hello' -DelayMs $Random.Next(1, 8)
            Emit-TcpPacket @emitCommon -FromSource $false -Flags 'PA' -Payload (Get-RandomPayload -Random $Random -Length $Random.Next(100, 180) -TlsRecordType 'handshake') -PayloadKind 'tls_server_hello' -DelayMs $Random.Next(1, 8)
            Emit-TcpPacket @emitCommon -FromSource $true -Flags 'PA' -Payload (Get-RandomPayload -Random $Random -Length $Random.Next(40, 90) -TlsRecordType 'application') -PayloadKind 'keepalive' -DelayMs $Random.Next(2, 20)
            Emit-TcpPacket @emitCommon -FromSource $false -Flags 'PA' -Payload (Get-RandomPayload -Random $Random -Length $Random.Next(40, 90) -TlsRecordType 'application') -PayloadKind 'keepalive_ack' -DelayMs $Random.Next(2, 20)
        }
        default {
            throw "Unsupported profile: $Profile"
        }
    }

    Emit-TcpPacket @emitCommon -FromSource $true -Flags 'FA' -Payload ([byte[]]::new(0)) -PayloadKind 'tcp_fin' -DelayMs $Random.Next(4, 20)
    Emit-TcpPacket @emitCommon -FromSource $false -Flags 'A' -Payload ([byte[]]::new(0)) -PayloadKind 'tcp_ack' -DelayMs $Random.Next(1, 6)
    Emit-TcpPacket @emitCommon -FromSource $false -Flags 'FA' -Payload ([byte[]]::new(0)) -PayloadKind 'tcp_fin' -DelayMs $Random.Next(1, 8)
    Emit-TcpPacket @emitCommon -FromSource $true -Flags 'A' -Payload ([byte[]]::new(0)) -PayloadKind 'tcp_ack' -DelayMs $Random.Next(1, 6)

    $script:FlowRecords.Add([ordered]@{
        scenario = $ScenarioName
        flow_id = ('{0}-{1:D6}' -f $ScenarioName, ($script:FlowRecords.Count + 1))
        flow_index = $FlowIndex
        session_type = $SessionType
        phase = $Phase
        route_id = $RouteId
        circuit_id = $CircuitId
        client_id = $ClientId
        service_id = $ServiceId
        initiator_role = $SourceNode.role
        responder_role = $DestinationNode.role
        src_ip = $SourceNode.ip
        src_port = $sourcePort
        dst_ip = $DestinationNode.ip
        dst_port = $destinationPort
        packet_count = $flowPacketCount
        byte_count = $flowByteCount
        start_ts_ms = $flowStart
        end_ts_ms = $flowEnd
        duration_ms = [Math]::Max(0, $flowEnd - $flowStart)
    })

    return [int][Math]::Round($timestamp)
}

function Add-BrowsingSession {
    param(
        [int]$Index,
        [hashtable]$Topology,
        [System.Random]$Random,
        [string]$ScenarioName,
        [hashtable]$SessionStore,
        [hashtable]$WeightModel
    )

    $client = Select-RandomNode -Pool $Topology.clients -Random $Random
    $guard = Select-RandomNode -Pool $Topology.guards -Random $Random
    $middle = Select-RandomNode -Pool $Topology.middles -Random $Random
    $exit = Select-RandomNode -Pool $Topology.exits -Random $Random
    $server = Select-RandomNode -Pool $Topology.web_servers -Random $Random
    $routeId = 'route-browsing-{0:D4}' -f $Index
    $circuitId = 'circuit-browsing-{0:D4}' -f $Index
    $startTimestamp = Get-WeightedStartTimestamp -Random $Random -WeightModel $WeightModel
    $flowIndex = 1

    $timestamp = Add-TcpFlow -ScenarioName $ScenarioName -SessionType 'browsing' -Phase 'circuit_setup' -RouteId $routeId -CircuitId $circuitId -ClientId $client.id -ServiceId '' -SourceNode $client -DestinationNode $guard -StartTimestampMs $startTimestamp -Profile 'relay' -Random $Random -FlowIndex $flowIndex
    $flowIndex += 1
    $timestamp = Add-TcpFlow -ScenarioName $ScenarioName -SessionType 'browsing' -Phase 'relay_extend' -RouteId $routeId -CircuitId $circuitId -ClientId $client.id -ServiceId '' -SourceNode $guard -DestinationNode $middle -StartTimestampMs ($timestamp + $Random.Next(2, 12)) -Profile 'relay' -Random $Random -FlowIndex $flowIndex
    $flowIndex += 1
    $timestamp = Add-TcpFlow -ScenarioName $ScenarioName -SessionType 'browsing' -Phase 'relay_extend' -RouteId $routeId -CircuitId $circuitId -ClientId $client.id -ServiceId '' -SourceNode $middle -DestinationNode $exit -StartTimestampMs ($timestamp + $Random.Next(2, 12)) -Profile 'relay' -Random $Random -FlowIndex $flowIndex
    $flowIndex += 1
    $timestamp = Add-TcpFlow -ScenarioName $ScenarioName -SessionType 'browsing' -Phase 'exit_transfer' -RouteId $routeId -CircuitId $circuitId -ClientId $client.id -ServiceId '' -SourceNode $exit -DestinationNode $server -StartTimestampMs ($timestamp + $Random.Next(4, 16)) -Profile 'web' -Random $Random -FlowIndex $flowIndex

    $sessionStore[$routeId] = [ordered]@{
        session_id = ('browsing-{0:D4}' -f $Index)
        session_type = 'browsing'
        route_id = $routeId
        client_id = $client.id
        service_id = ''
        start_ts_ms = $startTimestamp
        phases = @('circuit_setup', 'relay_extend', 'exit_transfer')
        has_exit_server_flow = $true
    }
}

function Add-HiddenServiceSession {
    param(
        [int]$Index,
        [hashtable]$Topology,
        [System.Random]$Random,
        [string]$ScenarioName,
        [hashtable]$SessionStore,
        [hashtable]$WeightModel
    )

    $client = Select-RandomNode -Pool $Topology.clients -Random $Random
    $clientGuard = Select-RandomNode -Pool $Topology.guards -Random $Random
    $clientMiddle = Select-RandomNode -Pool $Topology.middles -Random $Random
    $directory = Select-RandomNode -Pool $Topology.directories -Random $Random
    $introRelay = Select-DistinctNode -Pool $Topology.middles -Random $Random -ExcludedIds @($clientMiddle.id)
    $rendezvousRelay = Select-DistinctNode -Pool $Topology.middles -Random $Random -ExcludedIds @($clientMiddle.id, $introRelay.id)
    $service = Select-RandomNode -Pool $Topology.hidden_services -Random $Random
    $serviceGuard = Select-DistinctNode -Pool $Topology.guards -Random $Random -ExcludedIds @($clientGuard.id)
    $serviceMiddle = Select-DistinctNode -Pool $Topology.middles -Random $Random -ExcludedIds @($clientMiddle.id, $introRelay.id, $rendezvousRelay.id)
    $routeId = 'route-hidden-{0:D4}' -f $Index
    $descriptorCircuit = 'circuit-hidden-{0:D4}-descriptor' -f $Index
    $introductionCircuit = 'circuit-hidden-{0:D4}-introduction' -f $Index
    $clientRendezvousCircuit = 'circuit-hidden-{0:D4}-client-rendezvous' -f $Index
    $serviceRendezvousCircuit = 'circuit-hidden-{0:D4}-service-rendezvous' -f $Index
    $startTimestamp = Get-WeightedStartTimestamp -Random $Random -WeightModel $WeightModel
    $flowIndex = 1

    $timestamp = Add-TcpFlow -ScenarioName $ScenarioName -SessionType 'hidden_service' -Phase 'descriptor_lookup' -RouteId $routeId -CircuitId $descriptorCircuit -ClientId $client.id -ServiceId $service.id -SourceNode $client -DestinationNode $clientGuard -StartTimestampMs $startTimestamp -Profile 'relay' -Random $Random -FlowIndex $flowIndex
    $flowIndex += 1
    $timestamp = Add-TcpFlow -ScenarioName $ScenarioName -SessionType 'hidden_service' -Phase 'descriptor_lookup' -RouteId $routeId -CircuitId $descriptorCircuit -ClientId $client.id -ServiceId $service.id -SourceNode $clientGuard -DestinationNode $clientMiddle -StartTimestampMs ($timestamp + $Random.Next(2, 10)) -Profile 'relay' -Random $Random -FlowIndex $flowIndex
    $flowIndex += 1
    $timestamp = Add-TcpFlow -ScenarioName $ScenarioName -SessionType 'hidden_service' -Phase 'descriptor_lookup' -RouteId $routeId -CircuitId $descriptorCircuit -ClientId $client.id -ServiceId $service.id -SourceNode $clientMiddle -DestinationNode $directory -StartTimestampMs ($timestamp + $Random.Next(2, 10)) -Profile 'directory' -Random $Random -FlowIndex $flowIndex
    $flowIndex += 1

    $timestamp = Add-TcpFlow -ScenarioName $ScenarioName -SessionType 'hidden_service' -Phase 'introduction' -RouteId $routeId -CircuitId $introductionCircuit -ClientId $client.id -ServiceId $service.id -SourceNode $client -DestinationNode $clientGuard -StartTimestampMs ($timestamp + $Random.Next(10, 40)) -Profile 'relay' -Random $Random -FlowIndex $flowIndex
    $flowIndex += 1
    $timestamp = Add-TcpFlow -ScenarioName $ScenarioName -SessionType 'hidden_service' -Phase 'introduction' -RouteId $routeId -CircuitId $introductionCircuit -ClientId $client.id -ServiceId $service.id -SourceNode $clientGuard -DestinationNode $clientMiddle -StartTimestampMs ($timestamp + $Random.Next(2, 10)) -Profile 'relay' -Random $Random -FlowIndex $flowIndex
    $flowIndex += 1
    $timestamp = Add-TcpFlow -ScenarioName $ScenarioName -SessionType 'hidden_service' -Phase 'introduction' -RouteId $routeId -CircuitId $introductionCircuit -ClientId $client.id -ServiceId $service.id -SourceNode $clientMiddle -DestinationNode $introRelay -StartTimestampMs ($timestamp + $Random.Next(2, 10)) -Profile 'relay' -Random $Random -FlowIndex $flowIndex
    $flowIndex += 1

    $timestamp = Add-TcpFlow -ScenarioName $ScenarioName -SessionType 'hidden_service' -Phase 'rendezvous_setup' -RouteId $routeId -CircuitId $clientRendezvousCircuit -ClientId $client.id -ServiceId $service.id -SourceNode $client -DestinationNode $clientGuard -StartTimestampMs ($timestamp + $Random.Next(8, 30)) -Profile 'relay' -Random $Random -FlowIndex $flowIndex
    $flowIndex += 1
    $timestamp = Add-TcpFlow -ScenarioName $ScenarioName -SessionType 'hidden_service' -Phase 'rendezvous_setup' -RouteId $routeId -CircuitId $clientRendezvousCircuit -ClientId $client.id -ServiceId $service.id -SourceNode $clientGuard -DestinationNode $clientMiddle -StartTimestampMs ($timestamp + $Random.Next(2, 10)) -Profile 'relay' -Random $Random -FlowIndex $flowIndex
    $flowIndex += 1
    $timestamp = Add-TcpFlow -ScenarioName $ScenarioName -SessionType 'hidden_service' -Phase 'rendezvous_setup' -RouteId $routeId -CircuitId $clientRendezvousCircuit -ClientId $client.id -ServiceId $service.id -SourceNode $clientMiddle -DestinationNode $rendezvousRelay -StartTimestampMs ($timestamp + $Random.Next(2, 10)) -Profile 'relay' -Random $Random -FlowIndex $flowIndex
    $flowIndex += 1

    $timestamp = Add-TcpFlow -ScenarioName $ScenarioName -SessionType 'hidden_service' -Phase 'rendezvous_setup' -RouteId $routeId -CircuitId $serviceRendezvousCircuit -ClientId $client.id -ServiceId $service.id -SourceNode $service -DestinationNode $serviceGuard -StartTimestampMs ($timestamp + $Random.Next(8, 30)) -Profile 'relay' -Random $Random -FlowIndex $flowIndex
    $flowIndex += 1
    $timestamp = Add-TcpFlow -ScenarioName $ScenarioName -SessionType 'hidden_service' -Phase 'rendezvous_setup' -RouteId $routeId -CircuitId $serviceRendezvousCircuit -ClientId $client.id -ServiceId $service.id -SourceNode $serviceGuard -DestinationNode $serviceMiddle -StartTimestampMs ($timestamp + $Random.Next(2, 10)) -Profile 'relay' -Random $Random -FlowIndex $flowIndex
    $flowIndex += 1
    $timestamp = Add-TcpFlow -ScenarioName $ScenarioName -SessionType 'hidden_service' -Phase 'rendezvous_setup' -RouteId $routeId -CircuitId $serviceRendezvousCircuit -ClientId $client.id -ServiceId $service.id -SourceNode $serviceMiddle -DestinationNode $rendezvousRelay -StartTimestampMs ($timestamp + $Random.Next(2, 10)) -Profile 'relay' -Random $Random -FlowIndex $flowIndex
    $flowIndex += 1

    $timestamp = Add-TcpFlow -ScenarioName $ScenarioName -SessionType 'hidden_service' -Phase 'hidden_service_data' -RouteId $routeId -CircuitId $clientRendezvousCircuit -ClientId $client.id -ServiceId $service.id -SourceNode $client -DestinationNode $clientGuard -StartTimestampMs ($timestamp + $Random.Next(6, 20)) -Profile 'hidden_app' -Random $Random -FlowIndex $flowIndex
    $flowIndex += 1
    $timestamp = Add-TcpFlow -ScenarioName $ScenarioName -SessionType 'hidden_service' -Phase 'hidden_service_data' -RouteId $routeId -CircuitId $clientRendezvousCircuit -ClientId $client.id -ServiceId $service.id -SourceNode $clientGuard -DestinationNode $clientMiddle -StartTimestampMs ($timestamp + $Random.Next(2, 10)) -Profile 'hidden_app' -Random $Random -FlowIndex $flowIndex
    $flowIndex += 1
    $timestamp = Add-TcpFlow -ScenarioName $ScenarioName -SessionType 'hidden_service' -Phase 'hidden_service_data' -RouteId $routeId -CircuitId $clientRendezvousCircuit -ClientId $client.id -ServiceId $service.id -SourceNode $clientMiddle -DestinationNode $rendezvousRelay -StartTimestampMs ($timestamp + $Random.Next(2, 10)) -Profile 'hidden_app' -Random $Random -FlowIndex $flowIndex
    $flowIndex += 1
    $timestamp = Add-TcpFlow -ScenarioName $ScenarioName -SessionType 'hidden_service' -Phase 'hidden_service_data' -RouteId $routeId -CircuitId $serviceRendezvousCircuit -ClientId $client.id -ServiceId $service.id -SourceNode $service -DestinationNode $serviceGuard -StartTimestampMs ($timestamp + $Random.Next(2, 10)) -Profile 'hidden_app' -Random $Random -FlowIndex $flowIndex
    $flowIndex += 1
    $timestamp = Add-TcpFlow -ScenarioName $ScenarioName -SessionType 'hidden_service' -Phase 'hidden_service_data' -RouteId $routeId -CircuitId $serviceRendezvousCircuit -ClientId $client.id -ServiceId $service.id -SourceNode $serviceGuard -DestinationNode $serviceMiddle -StartTimestampMs ($timestamp + $Random.Next(2, 10)) -Profile 'hidden_app' -Random $Random -FlowIndex $flowIndex
    $flowIndex += 1
    $timestamp = Add-TcpFlow -ScenarioName $ScenarioName -SessionType 'hidden_service' -Phase 'hidden_service_data' -RouteId $routeId -CircuitId $serviceRendezvousCircuit -ClientId $client.id -ServiceId $service.id -SourceNode $serviceMiddle -DestinationNode $rendezvousRelay -StartTimestampMs ($timestamp + $Random.Next(2, 10)) -Profile 'hidden_app' -Random $Random -FlowIndex $flowIndex

    $SessionStore[$routeId] = [ordered]@{
        session_id = ('hidden-service-{0:D4}' -f $Index)
        session_type = 'hidden_service'
        route_id = $routeId
        client_id = $client.id
        service_id = $service.id
        start_ts_ms = $startTimestamp
        phases = @('descriptor_lookup', 'introduction', 'rendezvous_setup', 'hidden_service_data')
        has_exit_server_flow = $false
    }
}

function Add-MaintenanceSession {
    param(
        [int]$Index,
        [hashtable]$Topology,
        [System.Random]$Random,
        [string]$ScenarioName,
        [hashtable]$SessionStore,
        [hashtable]$WeightModel
    )

    $routeId = 'route-maintenance-{0:D4}' -f $Index
    $circuitId = 'circuit-maintenance-{0:D4}' -f $Index
    $startTimestamp = Get-WeightedStartTimestamp -Random $Random -WeightModel $WeightModel
    $maintenanceMode = @('directory_fetch', 'relay_keepalive', 'circuit_rotation')[$Random.Next(0, 3)]
    $client = Select-RandomNode -Pool $Topology.clients -Random $Random
    $guard = Select-RandomNode -Pool $Topology.guards -Random $Random
    $middle = Select-RandomNode -Pool $Topology.middles -Random $Random
    $exit = Select-RandomNode -Pool $Topology.exits -Random $Random
    $directory = Select-RandomNode -Pool $Topology.directories -Random $Random
    $flowIndex = 1
    $phaseList = @()

    switch ($maintenanceMode) {
        'directory_fetch' {
            $phaseList += 'directory_fetch'
            $null = Add-TcpFlow -ScenarioName $ScenarioName -SessionType 'maintenance' -Phase 'directory_fetch' -RouteId $routeId -CircuitId $circuitId -ClientId $client.id -ServiceId '' -SourceNode $client -DestinationNode $directory -StartTimestampMs $startTimestamp -Profile 'directory' -Random $Random -FlowIndex $flowIndex
        }
        'relay_keepalive' {
            $phaseList += 'relay_keepalive'
            $timestamp = Add-TcpFlow -ScenarioName $ScenarioName -SessionType 'maintenance' -Phase 'relay_keepalive' -RouteId $routeId -CircuitId $circuitId -ClientId $client.id -ServiceId '' -SourceNode $guard -DestinationNode $middle -StartTimestampMs $startTimestamp -Profile 'keepalive' -Random $Random -FlowIndex $flowIndex
            $flowIndex += 1
            $null = Add-TcpFlow -ScenarioName $ScenarioName -SessionType 'maintenance' -Phase 'relay_keepalive' -RouteId $routeId -CircuitId $circuitId -ClientId $client.id -ServiceId '' -SourceNode $middle -DestinationNode $exit -StartTimestampMs ($timestamp + $Random.Next(3, 14)) -Profile 'keepalive' -Random $Random -FlowIndex $flowIndex
        }
        'circuit_rotation' {
            $phaseList += 'circuit_rotation'
            $timestamp = Add-TcpFlow -ScenarioName $ScenarioName -SessionType 'maintenance' -Phase 'circuit_rotation' -RouteId $routeId -CircuitId $circuitId -ClientId $client.id -ServiceId '' -SourceNode $client -DestinationNode $guard -StartTimestampMs $startTimestamp -Profile 'relay' -Random $Random -FlowIndex $flowIndex
            $flowIndex += 1
            $timestamp = Add-TcpFlow -ScenarioName $ScenarioName -SessionType 'maintenance' -Phase 'circuit_rotation' -RouteId $routeId -CircuitId $circuitId -ClientId $client.id -ServiceId '' -SourceNode $guard -DestinationNode $middle -StartTimestampMs ($timestamp + $Random.Next(3, 14)) -Profile 'relay' -Random $Random -FlowIndex $flowIndex
            $flowIndex += 1
            $null = Add-TcpFlow -ScenarioName $ScenarioName -SessionType 'maintenance' -Phase 'circuit_rotation' -RouteId $routeId -CircuitId $circuitId -ClientId $client.id -ServiceId '' -SourceNode $middle -DestinationNode $exit -StartTimestampMs ($timestamp + $Random.Next(3, 14)) -Profile 'keepalive' -Random $Random -FlowIndex $flowIndex
        }
    }

    $SessionStore[$routeId] = [ordered]@{
        session_id = ('maintenance-{0:D4}' -f $Index)
        session_type = 'maintenance'
        route_id = $routeId
        client_id = $client.id
        service_id = ''
        start_ts_ms = $startTimestamp
        phases = $phaseList
        has_exit_server_flow = $false
    }
}

function Write-PcapFile {
    param(
        [string]$Path,
        [System.Collections.Generic.List[object]]$Packets
    )

    $directory = Split-Path -Parent $Path
    if (-not (Test-Path -LiteralPath $directory)) {
        New-Item -ItemType Directory -Force -Path $directory | Out-Null
    }

    $fileStream = [System.IO.File]::Open($Path, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
    try {
        $writer = [System.IO.BinaryWriter]::new($fileStream)
        try {
            $writer.Write([uint32]2712847316)
            $writer.Write([uint16]2)
            $writer.Write([uint16]4)
            $writer.Write([int32]0)
            $writer.Write([uint32]0)
            $writer.Write([uint32]65535)
            $writer.Write([uint32]1)

            foreach ($packet in $Packets) {
                $seconds = [uint32][Math]::Floor($packet.ts_ms / 1000)
                $microseconds = [uint32](($packet.ts_ms % 1000) * 1000)
                $frameLength = [uint32]$packet.frame.Length
                $writer.Write($seconds)
                $writer.Write($microseconds)
                $writer.Write($frameLength)
                $writer.Write($frameLength)
                $writer.Write([byte[]]$packet.frame)
            }
        } finally {
            $writer.Dispose()
        }
    } finally {
        $fileStream.Dispose()
    }
}

function Get-PcapPacketCount {
    param([string]$Path)

    $fileStream = [System.IO.File]::OpenRead($Path)
    try {
        $reader = [System.IO.BinaryReader]::new($fileStream)
        try {
            $magic = $reader.ReadUInt32()
            if ($magic -ne [uint32]2712847316) {
                throw "Unexpected PCAP magic for $Path"
            }

            $null = $reader.ReadUInt16()
            $null = $reader.ReadUInt16()
            $null = $reader.ReadInt32()
            $null = $reader.ReadUInt32()
            $null = $reader.ReadUInt32()
            $null = $reader.ReadUInt32()

            $count = 0
            while ($fileStream.Position -lt $fileStream.Length) {
                $seconds = $reader.ReadUInt32()
                $microseconds = $reader.ReadUInt32()
                $capturedLength = $reader.ReadUInt32()
                $originalLength = $reader.ReadUInt32()
                if ($capturedLength -ne $originalLength) {
                    throw "Captured length mismatch in $Path"
                }
                $payload = $reader.ReadBytes([int]$capturedLength)
                if ($payload.Length -ne $capturedLength) {
                    throw "Unexpected end of PCAP record in $Path"
                }
                $count += 1
            }

            return $count
        } finally {
            $reader.Dispose()
        }
    } finally {
        $fileStream.Dispose()
    }
}

function Write-JsonFile {
    param(
        [string]$Path,
        $Object
    )

    $json = $Object | ConvertTo-Json -Depth 8
    [System.IO.File]::WriteAllText($Path, $json, [System.Text.UTF8Encoding]::new($false))
}

function Write-JsonLinesFile {
    param(
        [string]$Path,
        [System.Collections.Generic.List[object]]$Rows
    )

    $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
    $writer = [System.IO.StreamWriter]::new($Path, $false, $utf8NoBom)
    try {
        foreach ($row in $Rows) {
            $jsonRow = [pscustomobject][ordered]@{
                packet_id = $row.packet_id
                ts_ms = $row.ts_ms
                scenario = $row.scenario
                session_type = $row.session_type
                phase = $row.phase
                route_id = $row.route_id
                circuit_id = $row.circuit_id
                client_id = $row.client_id
                service_id = $row.service_id
                src_role = $row.src_role
                dst_role = $row.dst_role
                src_ip = $row.src_ip
                src_port = $row.src_port
                dst_ip = $row.dst_ip
                dst_port = $row.dst_port
                tcp_flags = $row.tcp_flags
                payload_kind = $row.payload_kind
                payload_len = $row.payload_len
            }
            $line = $jsonRow | ConvertTo-Json -Compress -Depth 4
            $writer.WriteLine($line)
        }
    } finally {
        $writer.Dispose()
    }
}

function Write-MarkdownFile {
    param(
        [string]$Path,
        [string]$Content
    )

    [System.IO.File]::WriteAllText($Path, $Content, [System.Text.UTF8Encoding]::new($false))
}

function Get-Percentile {
    param(
        [double[]]$Values,
        [double]$Percentile
    )

    if (-not $Values -or $Values.Count -eq 0) {
        return 0.0
    }

    $sorted = $Values | Sort-Object
    $rank = [Math]::Ceiling(($Percentile / 100.0) * $sorted.Count) - 1
    $rank = [Math]::Max(0, [Math]::Min($rank, $sorted.Count - 1))
    return [double]$sorted[$rank]
}

function Build-MinuteFeatures {
    param(
        [System.Collections.Generic.List[object]]$Packets,
        [hashtable]$SessionStore
    )

    $features = [System.Collections.Generic.List[object]]::new()
    for ($minute = 0; $minute -lt 60; $minute++) {
        $start = $minute * 60000
        $end = $start + 60000
        $minutePackets = @($Packets | Where-Object { $_.ts_ms -ge $start -and $_.ts_ms -lt $end })
        $activeCircuitCount = (@($minutePackets | ForEach-Object { $_.circuit_id } | Where-Object { $_ } | Sort-Object -Unique)).Count
        $activeClientCount = (@($minutePackets | ForEach-Object { $_.client_id } | Where-Object { $_ } | Sort-Object -Unique)).Count
        $hiddenSessions = (@($SessionStore.Values | Where-Object { $_.session_type -eq 'hidden_service' -and $_.start_ts_ms -ge $start -and $_.start_ts_ms -lt $end })).Count
        $browsingSessions = (@($SessionStore.Values | Where-Object { $_.session_type -eq 'browsing' -and $_.start_ts_ms -ge $start -and $_.start_ts_ms -lt $end })).Count

        $arrivalDiffs = [System.Collections.Generic.List[double]]::new()
        for ($index = 1; $index -lt $minutePackets.Count; $index++) {
            $arrivalDiffs.Add([double]($minutePackets[$index].ts_ms - $minutePackets[$index - 1].ts_ms))
        }

        $totalBytes = 0
        foreach ($packet in $minutePackets) {
            $totalBytes += $packet.frame.Length
        }

        $features.Add([ordered]@{
            minute_index = $minute
            start_ts_ms = $start
            end_ts_ms = $end - 1
            packets = $minutePackets.Count
            bytes = $totalBytes
            active_circuits = $activeCircuitCount
            active_clients = $activeClientCount
            hidden_service_sessions = $hiddenSessions
            browsing_sessions = $browsingSessions
            mean_packet_size = if ($minutePackets.Count -gt 0) { [Math]::Round($totalBytes / $minutePackets.Count, 2) } else { 0.0 }
            p95_inter_arrival_ms = [Math]::Round((Get-Percentile -Values ([double[]]$arrivalDiffs) -Percentile 95), 2)
        })
    }

    return $features
}

function Get-WorkloadCounts {
    param([hashtable]$ScenarioConfig)

    $browsingCount = [int][Math]::Round($ScenarioConfig.total_sessions * $ScenarioConfig.shares.browsing)
    $hiddenCount = [int][Math]::Round($ScenarioConfig.total_sessions * $ScenarioConfig.shares.hidden_service)
    $maintenanceCount = $ScenarioConfig.total_sessions - $browsingCount - $hiddenCount

    return [ordered]@{
        browsing = $browsingCount
        hidden_service = $hiddenCount
        maintenance = $maintenanceCount
    }
}

function Validate-Scenario {
    param(
        [string]$ScenarioName,
        [string]$ScenarioPath,
        [hashtable]$ScenarioConfig,
        [System.Collections.Generic.List[object]]$Packets,
        [hashtable]$SessionStore
    )

    $pcapCount = Get-PcapPacketCount -Path (Join-Path $ScenarioPath 'traffic.pcap')
    $jsonlCount = ([System.IO.File]::ReadLines((Join-Path $ScenarioPath 'packets.jsonl')) | Measure-Object).Count
    $sessionCounts = [ordered]@{
        browsing = (@($SessionStore.Values | Where-Object { $_.session_type -eq 'browsing' })).Count
        hidden_service = (@($SessionStore.Values | Where-Object { $_.session_type -eq 'hidden_service' })).Count
        maintenance = (@($SessionStore.Values | Where-Object { $_.session_type -eq 'maintenance' })).Count
    }
    $totalSessions = $sessionCounts.browsing + $sessionCounts.hidden_service + $sessionCounts.maintenance
    $actualShares = [ordered]@{
        browsing = if ($totalSessions -gt 0) { [Math]::Round($sessionCounts.browsing / $totalSessions, 4) } else { 0.0 }
        hidden_service = if ($totalSessions -gt 0) { [Math]::Round($sessionCounts.hidden_service / $totalSessions, 4) } else { 0.0 }
        maintenance = if ($totalSessions -gt 0) { [Math]::Round($sessionCounts.maintenance / $totalSessions, 4) } else { 0.0 }
    }

    $shareChecks = [ordered]@{
        browsing = [Math]::Abs($actualShares.browsing - $ScenarioConfig.shares.browsing) -le 0.05
        hidden_service = [Math]::Abs($actualShares.hidden_service - $ScenarioConfig.shares.hidden_service) -le 0.05
        maintenance = [Math]::Abs($actualShares.maintenance - $ScenarioConfig.shares.maintenance) -le 0.05
    }

    $browsingSessionCheck = (@($SessionStore.Values | Where-Object { $_.session_type -eq 'browsing' -and -not $_.has_exit_server_flow })).Count -eq 0
    $hiddenPhaseCheck = (@($SessionStore.Values | Where-Object {
        $_.session_type -eq 'hidden_service' -and (
            ($_.phases -notcontains 'descriptor_lookup') -or
            ($_.phases -notcontains 'introduction') -or
            ($_.phases -notcontains 'rendezvous_setup')
        )
    })).Count -eq 0

    $validAddressPrefixes = @('10.10.', '10.20.', '10.30.', '10.40.', '198.18.', '198.19.')
    $addressCheck = $true
    foreach ($packet in $Packets) {
        $allValid = (@($validAddressPrefixes | Where-Object { $packet.src_ip.StartsWith($_) })).Count -gt 0
        $allValid = $allValid -and ((@($validAddressPrefixes | Where-Object { $packet.dst_ip.StartsWith($_) })).Count -gt 0)
        if (-not $allValid) {
            $addressCheck = $false
            break
        }
    }

    return [ordered]@{
        scenario = $ScenarioName
        pcap_packet_count = $pcapCount
        jsonl_packet_count = $jsonlCount
        packet_count_match = $pcapCount -eq $jsonlCount
        workload_share_checks = $shareChecks
        browsing_exit_server_check = $browsingSessionCheck
        hidden_service_phase_check = $hiddenPhaseCheck
        reserved_address_space_check = $addressCheck
        live_network_sockets_used = $false
        overall_passed = ($pcapCount -eq $jsonlCount) -and $shareChecks.browsing -and $shareChecks.hidden_service -and $shareChecks.maintenance -and $browsingSessionCheck -and $hiddenPhaseCheck -and $addressCheck
    }
}

function Write-ScenarioDocuments {
    param(
        [string]$ScenarioPath,
        [hashtable]$ScenarioConfig,
        [hashtable]$Topology,
        [hashtable]$Summary
    )

    $manifestLines = @(
        ('# {0} Dataset Manifest' -f $ScenarioConfig.name),
        '',
        ('Generated at: {0}' -f $ScriptGeneratedAt),
        '',
        '## Scenario',
        '',
        ('- Name: `{0}`' -f $ScenarioConfig.name),
        ('- Seed: `{0}`' -f $ScenarioConfig.seed),
        '- Virtual duration: `60 minutes`',
        ('- Sessions: `{0}`' -f $Summary.session_counts.total),
        ('- Workload mix target: browsing `{0}%`, hidden-service `{1}%`, maintenance `{2}%`' -f ([int]($ScenarioConfig.shares.browsing * 100)), ([int]($ScenarioConfig.shares.hidden_service * 100)), ([int]($ScenarioConfig.shares.maintenance * 100))),
        ('- Workload mix actual: browsing `{0}%`, hidden-service `{1}%`, maintenance `{2}%`' -f ([Math]::Round($Summary.workload_mix_actual.browsing * 100, 2)), ([Math]::Round($Summary.workload_mix_actual.hidden_service * 100, 2)), ([Math]::Round($Summary.workload_mix_actual.maintenance * 100, 2))),
        '',
        '## Topology',
        '',
        ('- Clients: `{0}` in `10.10.0.0/16`' -f $Topology.clients.Count),
        ('- Guards: `{0}` in `10.20.0.0/16`' -f $Topology.guards.Count),
        ('- Middles: `{0}` in `10.20.1.0/24`' -f $Topology.middles.Count),
        ('- Exits: `{0}` in `10.20.2.0/24`' -f $Topology.exits.Count),
        ('- Directories: `{0}` in `10.30.0.0/16`' -f $Topology.directories.Count),
        ('- Hidden services: `{0}` in `10.40.0.0/16`' -f $Topology.hidden_services.Count),
        ('- Synthetic web servers: `{0}` in `198.18.0.0/15`' -f $Topology.web_servers.Count),
        '',
        '## Files',
        '',
        '- `traffic.pcap`: Ethernet/IPv4/TCP capture with TLS-like synthetic payload shapes.',
        '- `packets.jsonl`: one JSON object per packet with route, circuit, phase, and endpoint labels.',
        '- `flows.csv`: one row per TCP flow with start/end timestamps, byte count, packet count, and route membership.',
        '- `minute_features.csv`: one-minute aggregates for packet volume, client activity, circuit activity, and inter-arrival timing.',
        '- `summary.json`: scenario metadata, counts, actual workload shares, and validation results.',
        '- `analysis_guide.md`: exact thesis comparison suggestions for this scenario versus your project traffic.',
        '',
        '## packets.jsonl schema',
        '',
        '- `packet_id`',
        '- `ts_ms`',
        '- `scenario`',
        '- `session_type`',
        '- `phase`',
        '- `route_id`',
        '- `circuit_id`',
        '- `client_id`',
        '- `service_id`',
        '- `src_role`',
        '- `dst_role`',
        '- `src_ip`',
        '- `src_port`',
        '- `dst_ip`',
        '- `dst_port`',
        '- `tcp_flags`',
        '- `payload_kind`',
        '- `payload_len`',
        '',
        '## flows.csv schema',
        '',
        '- `flow_id`',
        '- `flow_index`',
        '- `session_type`',
        '- `phase`',
        '- `route_id`',
        '- `circuit_id`',
        '- `client_id`',
        '- `service_id`',
        '- `initiator_role`',
        '- `responder_role`',
        '- `src_ip`',
        '- `src_port`',
        '- `dst_ip`',
        '- `dst_port`',
        '- `packet_count`',
        '- `byte_count`',
        '- `start_ts_ms`',
        '- `end_ts_ms`',
        '- `duration_ms`',
        '',
        '## Validation',
        '',
        ('- Packet count match: `{0}`' -f $Summary.validation.packet_count_match),
        ('- Browsing sessions end in exit-to-server flow: `{0}`' -f $Summary.validation.browsing_exit_server_check),
        ('- Hidden-service sessions include descriptor/introduction/rendezvous phases: `{0}`' -f $Summary.validation.hidden_service_phase_check),
        ('- Reserved synthetic address space only: `{0}`' -f $Summary.validation.reserved_address_space_check),
        ('- Overall validation passed: `{0}`' -f $Summary.validation.overall_passed)
    )
    $manifest = $manifestLines -join [Environment]::NewLine

    $analysisGuideLines = @(
        ('# {0} Analysis Guide' -f $ScenarioConfig.name),
        '',
        'Use this dataset as the Tor-like comparison baseline for your thesis. This is synthetic traffic that imitates the shape of Tor transport and hidden-service behavior; it is not real Tor capture data.',
        '',
        '## Recommended comparisons against your project traffic',
        '',
        '1. Packet-size distribution',
        '   Compare histogram, median, p90, and p99 packet sizes for this dataset versus your own traffic.',
        '2. Inter-arrival distribution',
        '   Use `minute_features.csv` and `packets.jsonl` to compare mean, p95, and burstiness of packet arrival gaps.',
        '3. Flow duration',
        '   Compare `duration_ms` from `flows.csv` across browsing, hidden-service, and maintenance flows.',
        '4. Hop-count and route structure',
        '   Map logical route composition:',
        '   - browsing: client -> guard -> middle -> exit -> web server',
        '   - hidden-service: descriptor, introduction, rendezvous, and dual-sided application circuits',
        '5. Role-level byte share',
        '   Aggregate bytes by `src_role` and `dst_role` to show where traffic volume concentrates.',
        '6. Hidden-service proportion',
        '   Compare the share of hidden-service sessions and bytes to the same metric in your system.',
        '',
        '## Suggested thesis figures',
        '',
        ('- Figure 1: packet-size histogram for your traffic versus `{0}`' -f $ScenarioConfig.name),
        '- Figure 2: minute-by-minute packet volume comparison',
        '- Figure 3: minute-by-minute active circuits comparison',
        '- Figure 4: CDF of flow duration',
        '- Figure 5: byte share by role',
        '- Figure 6: hidden-service share versus browsing share',
        '',
        '## Suggested thesis tables',
        '',
        '- Table 1: scenario topology and addressing ranges',
        '- Table 2: workload share targets versus actual values',
        '- Table 3: packet count, flow count, mean packet size, p95 inter-arrival time',
        '- Table 4: browsing versus hidden-service duration statistics',
        '',
        '## Interpretation guidance',
        '',
        '- If your system has lower packet overhead but lower path diversity, discuss that tradeoff directly.',
        '- If your system shows fewer relay-like stages than this baseline, explain how that affects anonymity assumptions.',
        '- If your hidden-mode traffic differs strongly from the hidden-service pattern here, document the architectural reason, not just the metric difference.'
    )
    $analysisGuide = $analysisGuideLines -join [Environment]::NewLine

    Write-MarkdownFile -Path (Join-Path $ScenarioPath 'dataset_manifest.md') -Content $manifest
    Write-MarkdownFile -Path (Join-Path $ScenarioPath 'analysis_guide.md') -Content $analysisGuide
}

function Write-RootReadme {
    param([object[]]$ScenarioSummaries)

    $scenarioLines = foreach ($summary in $ScenarioSummaries) {
        '- `{0}`: seed `{1}`, packets `{2}`, validation `{3}`' -f $summary.name, $summary.seed, $summary.packet_count, $summary.validation.overall_passed
    }

    $contentLines = @(
        '# Synthetic Tor-Like Baseline Pack',
        '',
        "Generated at: $ScriptGeneratedAt",
        '',
        'Scenarios:',
        ($scenarioLines -join [Environment]::NewLine),
        '',
        'Each scenario folder contains:',
        '',
        '- `traffic.pcap`',
        '- `packets.jsonl`',
        '- `flows.csv`',
        '- `minute_features.csv`',
        '- `summary.json`',
        '- `dataset_manifest.md`',
        '- `analysis_guide.md`',
        '',
        'This pack is synthetic and fully offline. It does not use the real Tor network, live onion services, or public production endpoints.'
    )
    $content = $contentLines -join [Environment]::NewLine

    Write-MarkdownFile -Path (Join-Path $OutputRoot 'README.md') -Content $content
}

function Generate-Scenario {
    param([hashtable]$ScenarioConfig)

    Write-Host "Generating scenario $($ScenarioConfig.name) with seed $($ScenarioConfig.seed)..."
    $random = [System.Random]::new($ScenarioConfig.seed)
    $topology = New-Topology
    $weightModel = Get-MinuteWeightModel
    $workloadCounts = Get-WorkloadCounts -ScenarioConfig $ScenarioConfig

    $script:PacketRecords = [System.Collections.Generic.List[object]]::new()
    $script:FlowRecords = [System.Collections.Generic.List[object]]::new()
    $script:PacketOrder = 1
    $sessionStore = @{}

    for ($index = 1; $index -le $workloadCounts.browsing; $index++) {
        Add-BrowsingSession -Index $index -Topology $topology -Random $random -ScenarioName $ScenarioConfig.name -SessionStore $sessionStore -WeightModel $weightModel
    }
    for ($index = 1; $index -le $workloadCounts.hidden_service; $index++) {
        Add-HiddenServiceSession -Index $index -Topology $topology -Random $random -ScenarioName $ScenarioConfig.name -SessionStore $sessionStore -WeightModel $weightModel
    }
    for ($index = 1; $index -le $workloadCounts.maintenance; $index++) {
        Add-MaintenanceSession -Index $index -Topology $topology -Random $random -ScenarioName $ScenarioConfig.name -SessionStore $sessionStore -WeightModel $weightModel
    }

    $sortedPacketArray = @(
        $script:PacketRecords | Sort-Object `
            @{ Expression = { $_['ts_ms'] } ; Ascending = $true }, `
            @{ Expression = { $_['order'] } ; Ascending = $true }
    )
    $sortedPackets = [System.Collections.Generic.List[object]]::new()
    $packetId = 1
    foreach ($packet in $sortedPacketArray) {
        $sortedPackets.Add([ordered]@{
            packet_id = $packetId
            ts_ms = $packet.ts_ms
            scenario = $packet.scenario
            session_type = $packet.session_type
            phase = $packet.phase
            route_id = $packet.route_id
            circuit_id = $packet.circuit_id
            client_id = $packet.client_id
            service_id = $packet.service_id
            src_role = $packet.src_role
            dst_role = $packet.dst_role
            src_ip = $packet.src_ip
            src_port = $packet.src_port
            dst_ip = $packet.dst_ip
            dst_port = $packet.dst_port
            tcp_flags = $packet.tcp_flags
            payload_kind = $packet.payload_kind
            payload_len = $packet.payload_len
            frame = $packet.frame
        })
        $packetId += 1
    }

    $minuteFeatures = Build-MinuteFeatures -Packets $sortedPackets -SessionStore $sessionStore

    $scenarioPath = Join-Path $OutputRoot $ScenarioConfig.name
    New-Item -ItemType Directory -Force -Path $scenarioPath | Out-Null

    Write-PcapFile -Path (Join-Path $scenarioPath 'traffic.pcap') -Packets $sortedPackets
    Write-JsonLinesFile -Path (Join-Path $scenarioPath 'packets.jsonl') -Rows $sortedPackets
    @($script:FlowRecords | ForEach-Object { [pscustomobject]$_ }) | Export-Csv -Path (Join-Path $scenarioPath 'flows.csv') -NoTypeInformation -Encoding UTF8
    @($minuteFeatures | ForEach-Object { [pscustomobject]$_ }) | Export-Csv -Path (Join-Path $scenarioPath 'minute_features.csv') -NoTypeInformation -Encoding UTF8

    $actualSessionCounts = [ordered]@{
        browsing = (@($sessionStore.Values | Where-Object { $_.session_type -eq 'browsing' })).Count
        hidden_service = (@($sessionStore.Values | Where-Object { $_.session_type -eq 'hidden_service' })).Count
        maintenance = (@($sessionStore.Values | Where-Object { $_.session_type -eq 'maintenance' })).Count
    }
    $actualSessionCounts.total = $actualSessionCounts.browsing + $actualSessionCounts.hidden_service + $actualSessionCounts.maintenance

    $workloadActual = [ordered]@{
        browsing = [Math]::Round($actualSessionCounts.browsing / $actualSessionCounts.total, 4)
        hidden_service = [Math]::Round($actualSessionCounts.hidden_service / $actualSessionCounts.total, 4)
        maintenance = [Math]::Round($actualSessionCounts.maintenance / $actualSessionCounts.total, 4)
    }

    $validation = Validate-Scenario -ScenarioName $ScenarioConfig.name -ScenarioPath $scenarioPath -ScenarioConfig $ScenarioConfig -Packets $sortedPackets -SessionStore $sessionStore

    $summary = [ordered]@{
        name = $ScenarioConfig.name
        seed = $ScenarioConfig.seed
        generated_at = $ScriptGeneratedAt
        virtual_minutes = $TopologyDefinition.virtual_minutes
        topology = [ordered]@{
            clients = $topology.clients.Count
            guards = $topology.guards.Count
            middles = $topology.middles.Count
            exits = $topology.exits.Count
            directories = $topology.directories.Count
            hidden_services = $topology.hidden_services.Count
            web_servers = $topology.web_servers.Count
            address_ranges = [ordered]@{
                clients = '10.10.0.0/16'
                relays = '10.20.0.0/16'
                directories = '10.30.0.0/16'
                hidden_services = '10.40.0.0/16'
                synthetic_web_servers = '198.18.0.0/15'
            }
        }
        workload_mix_target = $ScenarioConfig.shares
        workload_mix_actual = $workloadActual
        session_counts = $actualSessionCounts
        packet_count = $sortedPackets.Count
        flow_count = $script:FlowRecords.Count
        validation = $validation
    }

    Write-JsonFile -Path (Join-Path $scenarioPath 'summary.json') -Object $summary
    Write-ScenarioDocuments -ScenarioPath $scenarioPath -ScenarioConfig $ScenarioConfig -Topology $topology -Summary $summary

    return $summary
}

New-Item -ItemType Directory -Force -Path $OutputRoot | Out-Null

$allSummaries = [System.Collections.Generic.List[object]]::new()
foreach ($scenario in $ScenarioDefinitions) {
    $allSummaries.Add((Generate-Scenario -ScenarioConfig $scenario))
}

Write-RootReadme -ScenarioSummaries $allSummaries

$allSummaries | ConvertTo-Json -Depth 6
