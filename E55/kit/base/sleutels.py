"""WebAuthn adapter for this isolated trial. No automatic fallback."""
from processen import rk,require
import sys,os,hmac
from types import SimpleNamespace
from fido2.webauthn import AttestedCredentialData,AuthenticationResponse,RegistrationResponse
from fido2.utils import websafe_decode,websafe_encode

def physical():
    require(sys.argv[1] in ('hardware','simulation'),'must specify arm')
    return sys.argv[1]=='hardware'

def prompt(text):
    print('\n'+(text if physical() else 'Simulation '+text.split(']')[0]+']'),flush=True)
    if physical():input('Press Enter when ready. ')

class RecordPublic:
    # Never export PRF extension results. Only signed authenticator and client data.
    def __init__(self,client,info):
        self.client,self.info=client,info
    def make_credential(self,options):
        return self.client.make_credential(options)
    def get_assertion(self,options):
        selected=self.client.get_assertion(options)
        response=selected.get_response(0)
        ad=response.response.authenticator_data
        require(int(ad.flags)&5==5,'presence/verification')
        require(response.raw_id==options.allow_credentials[0].id,'different credential')
        self.info['assertion']=dict(challenge=options.challenge.hex(),credential=response.raw_id.hex(),
            client=bytes(response.response.client_data).hex(),auth=bytes(ad).hex(),signature=response.response.signature.hex())
        return SimpleNamespace(get_response=lambda i:response)

class Mock:
    """Disposable software keys for an explicitly selected simulation only."""
    def __init__(self,directory=None):
        require(not physical(),'simulation disabled')
        self.auth=rk.SoftwareAuthenticator(rk.ROLES_RP if directory else rk.e34.RP_ID,
            rk.ROLES_ORIGIN if directory else rk.e34.ORIGIN,'ES256')
        if directory:
            from cryptography.hazmat.primitives.asymmetric import ec
            p=directory/'mock-device'
            if not p.exists():
                from cryptography.hazmat.primitives.serialization import Encoding,PrivateFormat,NoEncryption
                p.write_bytes(self.auth.key.private_bytes(Encoding.DER,PrivateFormat.PKCS8,NoEncryption())+self.auth.credential_id+os.urandom(32))
            else:
                from cryptography.hazmat.primitives.serialization import load_der_private_key
                raw=p.read_bytes()
                self.auth.key=load_der_private_key(raw[:-64],None)
                self.auth.credential_id=raw[-64:-32]
                self.auth.counter=2
            self.seed=p.read_bytes()[-32:]
    def make_credential(self,options):
        d=dict(self.auth.make_credential(options.challenge))
        if (options.extensions or {}).get('prf'):
            d['clientExtensionResults']={'prf':{'enabled':True}}
        return RegistrationResponse.from_dict(d)
    def get_assertion(self,options):
        d=dict(self.auth.get_assertion(options.challenge))
        if (options.extensions or {}).get('prf'):
            salt=options.extensions['prf']['eval']['first']
            if isinstance(salt,str):salt=websafe_decode(salt)
            d['clientExtensionResults']={'prf':{'results':{'first':websafe_encode(hmac.digest(self.seed,salt,'sha256'))}}}
        x=AuthenticationResponse.from_dict(d)
        return SimpleNamespace(get_response=lambda i:x)

def role_key(role,info,directory,public=None):
    if physical():
        require(not (directory/'mock-device').exists(),'test file')
        key=rk.hardware_key(role,info,public)
    else:
        from experiments.datalense_context.hardware import Key
        info['keys']={role:{}}
        key=Key(role,Mock(directory),rk.roles_server(),info)
        if public:key.credential=AttestedCredentialData(bytes.fromhex(public))
    key.client=RecordPublic(key.client,info)
    return key

def approver(report):
    from experiments.approval_binding import hardware as hw
    info={}
    report['approval_evidence']=info
    def confirm():
        if not physical():return True
        return input('Are the task and recipient A correct? Type YES in capitals and press Enter. ').strip()=='YES'
    if physical():
        return rk.coupling.windows_approver(confirm,info)
    real=hw.windows_client
    try:
        hw.windows_client=Mock
        return rk.coupling.windows_approver(confirm,info)
    finally:hw.windows_client=real
