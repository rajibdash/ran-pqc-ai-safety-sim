function results = simulate_ran_pqc_phy(varargin)
%SIMULATE_RAN_PQC_PHY Standalone Monte Carlo benchmark of PQC handshakes over the RAN.
%   RESULTS = SIMULATE_RAN_PQC_PHY('NumSlots', 500, 'ChannelProfile', 'TDL-C')
%   steps every interface and quantum-safe full-handshake profile in turn and
%   writes artifacts/matlab_pqc_phy_telemetry.json in the repository root.
%
%   Optional name-value pairs: 'MeanSnrDb' (12), 'Seed' (42), 'OutputFile'.
%
%   Author: Rajib Dash

repoRoot = fileparts(fileparts(mfilename('fullpath')));
p = inputParser;
addParameter(p, 'NumSlots', 500, @(x) isnumeric(x) && isscalar(x) && x >= 1 && x == floor(x));
addParameter(p, 'ChannelProfile', 'TDL-C', @(x) strcmp(x, 'TDL-C'));
addParameter(p, 'MeanSnrDb', 12, @(x) isnumeric(x) && isscalar(x));
addParameter(p, 'Seed', 42, @(x) isnumeric(x) && isscalar(x));
addParameter(p, 'OutputFile', fullfile(repoRoot, 'artifacts', 'matlab_pqc_phy_telemetry.json'));
parse(p, varargin{:});
opts = p.Results;

rng(opts.Seed);
interfaces = {'F1-C', 'E1', 'Xn-C', 'E2', 'A1', 'O-FH'};
profiles = {'HYBRID_PQC_L3', 'PURE_PQC_L5'};

records = cell(1, opts.NumSlots);
for slot = 1:opts.NumSlots
    interfaceName = interfaces{mod(slot - 1, numel(interfaces)) + 1};
    cycle = floor((slot - 1) / numel(interfaces));
    cryptoProfile = profiles{mod(cycle, numel(profiles)) + 1};
    snrDb = opts.MeanSnrDb + 5 * sin(0.3 * slot);
    records{slot} = step_ran_pqc_slot(interfaceName, cryptoProfile, snrDb, slot);
end
records = [records{:}];

latencies = sort([records.handshake_latency_ms]);
results = struct( ...
    'channel_profile', opts.ChannelProfile, ...
    'num_slots', opts.NumSlots, ...
    'seed', opts.Seed, ...
    'mean_latency_ms', mean(latencies), ...
    'p99_latency_ms', latencies(ceil(0.99 * numel(latencies))), ...
    'mean_bler', mean([records.bler]), ...
    'records', records);
outputDir = fileparts(opts.OutputFile);
if ~isempty(outputDir) && ~isfolder(outputDir)
    mkdir(outputDir);
end
fid = fopen(opts.OutputFile, 'w');
if fid < 0
    error('ranpqc:outputFile', 'Cannot write %s', opts.OutputFile);
end
closeFile = onCleanup(@() fclose(fid));
fprintf(fid, '%s', jsonencode(results));
end
