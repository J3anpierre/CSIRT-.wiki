rule jeanpierre

{
	meta:
	
        	Author =  "Jeanpierre"
        	date = "03-12-2022"
        	description = "Safecrypt Ransom"

	strings:
		$Variable1 = "SetWindowOrgEx"
		$Variable2 = "OpenEventLogW"
		$Variable3 = "LookupAccountNameW"

        condition:

        $Variable1 and $Variable2 and $Variable3
	
}
