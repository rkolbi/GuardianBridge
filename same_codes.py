"""SAME location codes (PSSCCC), shared by the NOAA receiver and the FEMA alerts check, so both
decide "is this alert for us?" the same way."""


def location_matches(locations, fips_codes):
    """True if any SAME location matches the configured codes (blank config = accept all).

    Codes are PSSCCC (https://www.weather.gov/nwr/sameenz): P = part of the county (0 = all or
    unspecified, 1-9 = northwest ... southeast), SS = state FIPS, CCC = county (000 = whole state);
    000000 = the whole country. A configured code with P = 0 takes alerts for any part of that
    county; one with P = 1-9 takes alerts for that part and for the whole county.
    """
    wanted = [str(c).strip() for c in (fips_codes or []) if str(c).strip()]
    if not wanted:
        return True
    wanted = [w.zfill(6) if len(w) <= 6 else w[-6:] for w in wanted]
    for loc in locations:
        loc = str(loc).zfill(6)
        if loc == "000000":
            return True
        part, state, county = loc[0], loc[1:3], loc[3:]
        for w in wanted:
            if w[1:3] != state:
                continue
            if county == "000":
                return True  # statewide alert for our state
            if w[3:] == county and (w[0] == "0" or part == "0" or part == w[0]):
                return True
    return False
