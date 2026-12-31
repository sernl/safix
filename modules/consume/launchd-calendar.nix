lib: schedule:
let
  midnight = {
    Hour = 0;
    Minute = 0;
  };
  first = midnight // {
    Day = 1;
  };
  aliases = {
    hourly.Minute = 0;
    daily = midnight;
    weekly = midnight // {
      Weekday = 1;
    };
    monthly = first;
    yearly = first // {
      Month = 1;
    };
  };
  weekdays = {
    Sun = 0;
    Mon = 1;
    Tue = 2;
    Wed = 3;
    Thu = 4;
    Fri = 5;
    Sat = 6;
  };
  time = builtins.match "((Sun|Mon|Tue|Wed|Thu|Fri|Sat) )?(\\*-\\*-\\* )?([01]?[0-9]|2[0-3]):([0-5][0-9])(:00)?" schedule;
  field = builtins.elemAt time;
in
aliases.${schedule} or (
  if time == null then
    throw "safix.rotation.onCalendar: launchd cannot represent '${schedule}'. Use hourly, daily, weekly, monthly, yearly, HH:MM or Mon *-*-* HH:MM:00."
  else
    {
      Hour = lib.toIntBase10 (field 3);
      Minute = lib.toIntBase10 (field 4);
    }
    // lib.optionalAttrs (field 1 != null) { Weekday = weekdays.${field 1}; }
)
