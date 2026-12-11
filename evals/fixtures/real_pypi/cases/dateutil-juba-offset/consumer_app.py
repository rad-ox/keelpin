from datetime import timezone

from dateutil.parser import isoparse
from dateutil.zoneinfo import get_zonefile_instance


def settlement_utc(local_time, zone):
    tz = get_zonefile_instance().zones[zone]
    scheduled = isoparse(local_time).replace(tzinfo=tz)
    return {"utc": scheduled.astimezone(timezone.utc).isoformat()}
