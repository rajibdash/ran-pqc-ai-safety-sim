function [numFragments, handshakeBytes] = compute_pqc_fragments(interfaceName, cryptoProfile)
%COMPUTE_PQC_FRAGMENTS MTU fragmentation for a PQC handshake on a RAN interface.
%   [N, BYTES] = COMPUTE_PQC_FRAGMENTS(INTERFACENAME, CRYPTOPROFILE) returns the
%   packet count after IPv4/SCTP overhead, and the handshake payload in bytes.
%
%   The numbers mirror config/pqc_profiles.yaml and config/ran_interfaces.yaml.
%   tests/test_configs.py checks that they stay identical.
%
%   Author: Rajib Dash

TRANSPORT_OVERHEAD_BYTES = 48;

switch char(cryptoProfile)
    case 'NULL_CIPHER_DEBUG',  handshakeBytes = 0;
    case 'CLASSICAL_ECC_P256', handshakeBytes = 256;
    case 'HYBRID_PQC_L3',      handshakeBytes = 4480;
    case 'PURE_PQC_L5',        handshakeBytes = 6192;
    case 'PSK_RESUMPTION_PQC', handshakeBytes = 320;
    otherwise
        error('ranpqc:unknownProfile', 'Unknown crypto profile: %s', char(cryptoProfile));
end

switch char(interfaceName)
    case 'F1-C', mtuBytes = 1500;
    case 'E1',   mtuBytes = 1500;
    case 'Xn-C', mtuBytes = 1500;
    case 'E2',   mtuBytes = 1500;
    case 'A1',   mtuBytes = 9000;
    case 'O-FH', mtuBytes = 1500;
    otherwise
        error('ranpqc:unknownInterface', 'Unknown RAN interface: %s', char(interfaceName));
end

numFragments = ceil(handshakeBytes / (mtuBytes - TRANSPORT_OVERHEAD_BYTES));
end
