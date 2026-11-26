// EXPECT: none
// prose that starts with a SQL keyword must stay quiet
pub const ALL: &[&str] = &[
    "Select an option from the list",
    "update the record",
    "Delete this item",
    "Begin the process",
    "Show details",
    "Set the value",
    "Call me maybe",
    "Commit changes to the draft",
    "Copy to clipboard",
    "Do not disturb",
    "Create a new report",
    "Drop the file here",
    "Grant access to the user",
    "Reset all filters",
];
