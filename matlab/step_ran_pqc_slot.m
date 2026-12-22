function state = step_ran_pqc_slot(interfaceName, cryptoProfile, snrDb, slotId)
%STEP_RAN_PQC_SLOT Advance one slot of the RAN PQC handshake model.
%   STATE = STEP_RAN_PQC_SLOT(INTERFACENAME, CRYPTOPROFILE, SNRDB, SLOTID) returns
%   a scalar struct. Python calls it through the MATLAB Engine API; field names
%   match RANSimulatorBridge.step_slot in src/bridge/live_matlab_bridge.py.
%
%   Author: Rajib Dash

[numFragments, handshakeBytes] = compute_pqc_fragments(interfaceName, cryptoProfile);

switch char(cryptoProfile)
    case 'NULL_CIPHER_DEBUG',  computeMs = 0.0;  rttMultiplier = 1.0;
    case 'CLASSICAL_ECC_P256', computeMs = 0.45; rttMultiplier = 1.0;
    case 'HYBRID_PQC_L3',      computeMs = 1.15; rttMultiplier = 1.15;
    case 'PURE_PQC_L5',        computeMs = 2.35; rttMultiplier = 1.35;
    case 'PSK_RESUMPTION_PQC', computeMs = 0.2;  rttMultiplier = 1.0;
end

switch char(interfaceName)
    case 'F1-C', baseRttMs = 1.8;
    case 'E1',   baseRttMs = 2.5;
    case 'Xn-C', baseRttMs = 2.1;
    case 'E2',   baseRttMs = 3.2;
    case 'A1',   baseRttMs = 8.5;
    case 'O-FH', baseRttMs = 0.6;
end

bler = simulate_tdlc_bler(snrDb);
fragLossProb = 1 - (1 - bler) ^ numFragments;
retransmissions = double(rand() < fragLossProb);
latencyMs = baseRttMs * rttMultiplier + computeMs + 0.12 * numFragments ...
    + retransmissions * (2.0 + 0.5 * numFragments) + abs(0.15 * randn());

state = struct( ...
    'slot_id', slotId, ...
    'interface', char(interfaceName), ...
    'crypto_profile', char(cryptoProfile), ...
    'snr_db', round(snrDb, 2), ...
    'bler', round(bler, 6), ...
    'handshake_bytes', handshakeBytes, ...
    'mtu_fragments', numFragments, ...
    'retransmissions', retransmissions, ...
    'handshake_latency_ms', round(latencyMs, 3));
end
