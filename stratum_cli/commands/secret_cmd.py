"""
Stratum CLI - Cryptographic Secret & Real Physical Entropy Harvester
===================================================================

Educational Architecture:
--------------------------
In modern Zero-Trust and multi-tenant architectures, secrets and passwords must:
1. Use OS-level Cryptographically Secure Pseudorandom Number Generators (CSPRNG).
2. Harvest real unpredictable physical and environmental entropy:
   - Planetary Atmospheric Chaos: Live meteorological dynamics (barometric pressure,
     temperature, wind velocity, humidity) sampled from diverse global latitudes.
   - Network Transit Jitter: Nanosecond packet transit variations.
   - Hardware CPU Jitter: Nanosecond instruction timing delta and memory allocation layout.
3. Compress all physical entropy sources into an HMAC-SHA512 sponge keyed by the OS kernel.
4. Avoid shell-escaping hazards (avoiding unescaped $, quotes, or backslashes)
   that cause catastrophic silent failures during Docker Compose environment interpolation.
"""

from typing import List
from ..core.entropy import generate_secure_secrets_batch
from ..core.i18n import t


def generate_secrets_command(
    length: int = 32,
    count: int = 1,
    quiet: bool = False,
    offline: bool = False,
) -> List[str]:
    """
    Generates high-entropy cryptographic secrets perturbed by real environmental and physical entropy.

    Args:
        length: Length of each generated secret (minimum 8, default 32).
        count: Number of secrets to generate (default 1).
        quiet: If True, outputs raw strings without decorative banners.
        offline: If True, bypasses external atmospheric weather requests and harvests local hardware jitter only.

    Returns:
        List of generated secrets.
    """
    if length < 8:
        length = 8
    if count < 1:
        count = 1

    secrets, audit = generate_secure_secrets_batch(
        length=length,
        count=count,
        offline_mode=offline,
    )

    if quiet:
        for s in secrets:
            print(s)
        return secrets

    # Rich Visual Banner with Real Physical Entropy Report
    sep_line = "=" * 76
    sub_sep = "-" * 76
    print(sep_line)
    print(f" {t('secret_banner_title')} ({count} gen | {length} chars)")
    print(sep_line)
    print(f" {t('secret_entropy_header')}")

    # 1. Atmospheric readings
    samples = audit.get("atmospheric_samples", [])
    if samples and not audit.get("offline"):
        sample_strs = []
        latencies = []
        for s in samples:
            city = s.get("location") or s.get("city", "Unknown")
            temp = s.get("temperature")
            pres = s.get("pressure")
            hum = s.get("humidity")
            wind = s.get("wind_speed")
            lat_ms = s.get("latency_ns", 0) / 1e6
            latencies.append(lat_ms)
            details = []
            if temp is not None:
                details.append(f"{temp}C")
            if pres is not None:
                details.append(f"{pres}hPa")
            if hum is not None:
                details.append(f"{hum}%")
            if wind is not None:
                details.append(f"{wind}km/h")
            sample_strs.append(f"{city} [{', '.join(details)}]")

        print(f"   {t('secret_weather_label')} {'; '.join(sample_strs)}")
        avg_lat = sum(latencies) / len(latencies) if latencies else 0.0
        print(f"   {t('secret_network_jitter', ms=avg_lat)}")
    else:
        print(f"   {t('secret_weather_label')} {t('secret_weather_offline')}")

    # 2. Hardware CPU timing jitter
    cycles = audit.get("jitter_cycles", 1000)
    variance = audit.get("jitter_variance_ns", 0)
    print(f"   {t('secret_cpu_jitter', cycles=cycles, variance=variance)}")

    # 3. Kernel CSPRNG pool
    print(f"   {t('secret_kernel_pool', bits=256)}")

    # 4. Cryptographic sponge
    total_bytes = audit.get("total_raw_entropy_bytes", 0)
    print(f"   {t('secret_sponge_label', bytes=total_bytes)}")

    print(sub_sep)
    if count == 1:
        print(f"  Secret : {secrets[0]}")
    else:
        for idx, s in enumerate(secrets, 1):
            print(f"  Secret #{idx:<2} : {s}")

    print(sub_sep)
    print(f"  {t('secret_ready_note')}")
    print(sep_line)

    return secrets
