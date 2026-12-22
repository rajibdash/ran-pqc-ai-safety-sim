function bler = simulate_tdlc_bler(snrDb)
%SIMULATE_TDLC_BLER BLER for one block-fading TDL-C channel realisation.
%   BLER = SIMULATE_TDLC_BLER(SNRDB) draws Rayleigh taps from the 3GPP TR 38.901
%   Table 7.7.2-3 (TDL-C) profile, reduces the frequency response to a
%   capacity-equivalent SNR and maps that to BLER with a logistic curve.
%
%   The logistic curve is a simulation assumption, not a link-level result. For
%   link-level accuracy, replace it with an nrTDLChannel / nrPDSCH simulation
%   (5G Toolbox). This function itself uses base MATLAB only.
%
%   Author: Rajib Dash

delays = [0 0.2099 0.2219 0.2329 0.2176 0.6366 0.6448 0.6560 0.6584 0.7935 0.8213 0.9336 ...
          1.2285 1.3083 2.1704 2.7105 4.2589 4.6003 5.4902 5.6077 6.3065 6.6374 7.0427 8.6523];
powersDb = [-4.4 -1.2 -3.5 -5.2 -2.5 0 -2.2 -3.9 -7.4 -7.1 -10.7 -11.1 ...
            -5.1 -6.8 -8.7 -13.2 -13.9 -13.9 -15.8 -17.1 -16 -15.7 -21.6 -22.8];
delaySpreadS = 300e-9;
bandwidthHz = 36e6;      % about 100 PRB at 30 kHz SCS
freqSamples = 16;

powers = 10 .^ (powersDb / 10);
powers = powers / sum(powers);
gains = sqrt(powers / 2) .* (randn(size(powers)) + 1i * randn(size(powers)));

freqs = bandwidthHz * (0:freqSamples - 1).' / freqSamples;
response = exp(-2i * pi * freqs * (delays * delaySpreadS)) * gains.';

capacity = mean(log2(1 + 10 ^ (snrDb / 10) * abs(response) .^ 2));
effSnrDb = 10 * log10(max(2 ^ capacity - 1, 1e-6));
bler = min(max(1 / (1 + exp(1.35 * (effSnrDb - 4.2))), 1e-5), 0.99);
end
