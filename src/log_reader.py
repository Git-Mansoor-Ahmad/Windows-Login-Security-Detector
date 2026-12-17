
import subprocess
import json


def read_login_events():
    """Retrieve detailed Windows successful and failed login events."""

    command = [
        "powershell.exe",
        "-NoProfile",
        "-Command",
        """
        $events = @(
            Get-WinEvent -FilterHashtable @{
                LogName = 'Security'
                Id = 4624, 4625
            } -MaxEvents 100 -ErrorAction SilentlyContinue |
            ForEach-Object {

                [xml]$xml = $_.ToXml()
                $data = @{}

                foreach ($item in $xml.Event.EventData.Data) {
                    $data[$item.Name] = $item.'#text'
                }

                [PSCustomObject]@{
                    TimeCreated = $_.TimeCreated.ToString('o')
                    EventID = $_.Id
                    RecordID = $_.RecordId
                    TargetUserName = $data['TargetUserName']
                    LogonType = $data['LogonType']
		    LogonTypeDescription = switch ($data['LogonType']) {
    '2'  { 'Interactive' }
    '3'  { 'Network' }
    '4'  { 'Batch' }
    '5'  { 'Service' }
    '7'  { 'Unlock' }
    '10' { 'Remote Interactive (RDP)' }
    '11' { 'Cached Interactive' }
    default { 'Other or Unknown' }
}
                    Status = $data['Status']
                    SubStatus = $data['SubStatus']
                    IpAddress = $data['IpAddress']
                    ProcessName = $data['ProcessName']
                    AuthenticationPackageName = $data['AuthenticationPackageName']
                    LogonResult = if ($_.Id -eq 4624) {
                        'Successful'
                    } else {
                        'Failed'
                    }
                }
            }
        )

        ConvertTo-Json -InputObject $events -Depth 4 -Compress
        """
    ]

    result = subprocess.run(
        command,
        capture_output=True,
        text=True
    )

    if result.returncode != 0:
        print("Error reading Windows Security logs:")
        print(result.stderr)
        return []

    if not result.stdout.strip():
        return []

    events = json.loads(result.stdout)

    return events if isinstance(events, list) else [events]


if __name__ == "__main__":
    login_events = read_login_events()

    successful = sum(
        1 for event in login_events if event["EventID"] == 4624
    )

    failed = sum(
        1 for event in login_events if event["EventID"] == 4625
    )

    print("Total login events:", len(login_events))
    print("Successful logins:", successful)
    print("Failed logins:", failed)

    for event in login_events:
        print("\n-----------------------------")
        print("Event ID:", event["EventID"])
        print("Result:", event["LogonResult"])
        print("Username:", event["TargetUserName"])
        print("Logon Type:", event["LogonType"])
        print("Logon Type Description:", event["LogonTypeDescription"])
        print("Source IP:", event["IpAddress"])
        print("Process:", event["ProcessName"])
