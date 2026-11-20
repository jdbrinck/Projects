import email
import email.policy

def get_domain(header_value):
    if header_value is None:
        return None
    return header_value.addresses[0].domain.lower()
    



with open("*FILE LOCATION*", "rb") as file:
    #content = file.read()

    msg = email.message_from_binary_file(file, policy=email.policy.default)
    headers = ['From', 'Subject', 'Reply-To', 'Content-Type', 'Cc']

    """
    for name in headers:
        print(name + ": " + msg.get(name, "Not Present"))
    """

    from_header = msg['From']

    '''
    print(from_header.addresses) # Prints (Address(display_name='IT Support', username='support', domain='micros0ft-help.com'),)
    print(from_header.addresses[0].display_name) # Prints IT Support
    print(from_header.addresses[0].username) # Prints support
    '''

    # print(from_header.addresses[0].domain) # Prints micros0ft-help.com

    from_domain = get_domain(msg['From'])
    reply_domain = get_domain(msg['Reply-To'])

    if from_domain is None:
        print("[ERROR] No From header found - could not analyze this email")
    
    elif reply_domain and reply_domain != from_domain:
        print(f"[!] WARNING: Reply-To mismatch - From: {from_domain} | Reply-To: {reply_domain}")
   
    else:
        print(f"[OK] No Reply-To mismatch - From: {from_domain}")
    

    
    """
    print(msg.get('From', 'Not Present'))
    print(msg.get('Subject', 'Not Present'))
    print(msg.get('Reply-To', 'Not Present'))
    print(msg.get('Content-Type', 'Not Present'))
    print(msg.get('Cc', 'Not Present'))
    """
