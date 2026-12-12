# domain_pulse
A python CLI tool that automates domain threat intelligence by querying the VirusTotal API. Turning a manual, one-by-one lookup process into a single-command batch report.


Problem It Solves
Security and support teams often need to check whether domains are flagged as malicious, but doing it manually through a web UI, one domain at a time, doesn’t scale. DomainPulse takes a list of domains, queries VirusTotal’s API for each one, and outputs a clean CSV report with verdicts, detection counts, and categories in seconds.


What It Does
- Accepts a list of domains as input
- Queries the VirusTotal API v3 (https://developers.virustotal.com/reference/overview) for each domain
- Extracts: malicious/suspicious/clean verdict, number of security vendors flagging the domain, and domain category
- Exports results to a timestamped CSV file
- Handles API rate limits automatically (free tier: 4 requests/minute)

Example Output:

domain,verdict,malicious_count,suspicious_count,total_engines,category,checked_at
google.com,clean,0,0,94,search engines,2026-12-12 09:14:33
malware.wicar.org,malicious,23,4,94,malware,2026-12-12 09:14:48
phishing-test.com,suspicious,0,6,94,unknown,2026-12-12 09:15:03

How to Run It:

1. Clone the repo
git clone https://github.com/YOUR_USERNAME/domainpulse.git
cd domainpulse
2. Install dependencies
pip install requests pandas python-dotenv colorama
3. Set up your API key
Create a .env file in the project root:


VIRUSTOTAL_API_KEY=your_api_key_here

Get a free API key at https://www.virustotal.com → Sign up → API Key.


Never commit your .env file. It’s already in .gitignore.
4. Run the script python domainpulse.py

The script will print progress to the terminal and save a CSV report to the /output folder.


Project Structure
domainpulse/
├── domainpulse.py        # Main script
├── domains.txt           # Input: one domain per line
├── output/               # Generated CSV reports land here
├── .env                  # Your API key (not committed)
├── .gitignore            # Excludes .env and output files
├── requirements.txt      # Python dependencies
└── README.md             # You are here

Dependencies


API Rate Limits
This tool uses the free tier of the VirusTotal API:

--> 4 requests per minute
--> 500 requests per day

The script automatically waits 15 seconds between requests to stay within limits. For larger domain lists, a paid VirusTotal plan is necessary.


What I Learned Building This:

How to authenticate and query a REST API using Python’s requests library
How to parse nested JSON responses to extract the fields I needed
How to use python-dotenv to manage API keys securely (no hardcoded secrets)
How to use pandas to structure results and export to CSV
How to handle rate limiting gracefully with time.sleep()
Basic project structure and .gitignore best practices for Pytho


What’s Next
[ ] Accept domains from a .txt file as CLI input (python domainpulse.py --file domains.txt)
[ ] Add a --threshold flag to only flag domains above a certain malicious count
[ ] Generate an HTML summary report in addition to CSV
[ ] Integrate with Slack to post alerts for high-risk domains
[ ] Add support for IP address lookups alongside domains

Author
Ana Sousa
Platform Support Analyst @ The Trade Desk
LinkedIn (https://www.linkedin.com/in/YOUR_PROFILE) · GitHub (https://github.com/anansousa)


License
MIT License — free to use, modify, and distribute.
