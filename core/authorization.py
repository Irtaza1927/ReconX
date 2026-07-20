# scan authorization validation and auditing module
# this module handles security compliance by verifying that the user has explicitly confirmed 
# their authorization permissions before starting a reconnaissance scan. it checks the state of the 
# frontend authorization checkbox, logs the target authentication audit log details to standard output,
# records ticket reference numbers, and blocks scanning operations if the checkbox flag is missing.
import logging
from core.errors import AuthorizationError

# configure simple logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("reconx.auth")

def verify_authorization(authorized_checked, ticket_id=None):
    # checks if authorization was confirmed and logs the confirmation
    if not authorized_checked:
        logger.warning("Authorization check failed. Scan blocked.")
        raise AuthorizationError("Scan blocked. Authorization confirmation is required.")
        
    auth_metadata = {
        "authorized": True,
        "ticket_id": ticket_id.strip() if ticket_id else "None"
    }
    
    logger.info(f"Authorization confirmed. Ticket ID: {auth_metadata['ticket_id']}")
    return auth_metadata
