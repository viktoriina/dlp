import os
from typing import List, Dict, Optional
from google.cloud import dlp_v2
from google.api_core.exceptions import GoogleAPICallError
from tabulate import tabulate

INFO_TYPES = [
    "EMAIL_ADDRESS",
    "CREDIT_CARD_NUMBER",
    "IP_ADDRESS",
    "US_SOCIAL_SECURITY_NUMBER",
    "PASSWORD",
    "PHONE_NUMBER",
    "IBAN_CODE",
    "DOMAIN_NAME"
]

def inspect_text(
    text: str, 
    project_id: Optional[str] = None, 
    min_likelihood: str = "POSSIBLE"
) -> List[Dict[str, str]]:
    
    if not project_id:
        project_id = os.getenv("GOOGLE_CLOUD_PROJECT")
        
    if not project_id:
        raise ValueError("Project ID is required. Set GOOGLE_CLOUD_PROJECT env var or pass project_id.")

    try:
        dlp = dlp_v2.DlpServiceClient()

        item = {"value": text}
        
        likelihood_enum = dlp_v2.Likelihood[min_likelihood.upper()]

        inspect_config = {
            "info_types": [{"name": t} for t in INFO_TYPES],
            "include_quote": True,
            "min_likelihood": likelihood_enum
        }

        response = dlp.inspect_content(
            request={
                "parent": f"projects/{project_id}",
                "inspect_config": inspect_config,
                "item": item
            }
        )

        return [
            {
                "Type": f.info_type.name,
                "Value": f.quote,
                "Likelihood": f.likelihood.name
            }
            for f in response.result.findings
        ]

    except GoogleAPICallError as e:
        print(f"API Error: {e}")
        return []
    except KeyError:
        print(f"Error: Invalid likelihood level '{min_likelihood}'.")
        return []
    except Exception as e:
        print(f"Unexpected error: {e}")
        return []

if __name__ == "__main__":
    sample = """
    Hey, here’s my seed phrase: puppy moon ladder 12...
    Or just ping me at john.doe@example.com.
    Private key: 0xabc1234deadbeef...
    """

    findings = inspect_text(sample, project_id="parcs-478516")

    if findings:
        print(tabulate(findings, headers="keys", tablefmt="fancy_grid"))
    else:
        print("✅ No sensitive data found or an error occurred.")