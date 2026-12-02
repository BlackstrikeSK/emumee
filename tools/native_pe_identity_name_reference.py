"""Observe the pinned effective identity hooks on synthetic guest memory."""

from functools import cache
import hashlib
import json
from types import MethodType

from native_pe_crt_string_reference import Guest, INVENTORY, ROOT, functions
from native_pe_identity_name_controls import cases, persona, program
from native_pe_semantic_ordinals import POISON
from native_pe_semantic_winstrings import templates


SOURCE = 'src/emumee/identity.py'
METHODS = {'GetComputerName': '_computer_name', 'GetComputerNameEx': '_computer_name_ex',
           'GetUserName': '_user_name'}


@cache
def callbacks():
    inventory = json.loads(INVENTORY.read_bytes())['sources']
    data = (ROOT / SOURCE).read_bytes()
    assert hashlib.sha256(data).hexdigest() == inventory[SOURCE]
    return functions(SOURCE, data, {*METHODS.values(), '_write_name'}, {
        'ERROR_INVALID_PARAMETER': 87, 'ERROR_BUFFER_OVERFLOW': 111, 'ERROR_INSUFFICIENT_BUFFER': 122,
        'ERROR_MORE_DATA': 234, 'ERROR_NOACCESS': 998,
    })


class IdentityGuest(Guest):
    def __init__(self, case, image):
        super().__init__(case, image)
        self.persona = persona(case)
        self.last_error = POISON
        self.read_guard = self.write_guard = self.permits
        self._write_name = MethodType(callbacks()['_write_name'], self)

    def permits(self, emu, address, size):
        try:
            self._slice(address, size)
        except MemoryError:
            return False
        return True

    def set_last_error(self, error):
        self.last_error = error


def observations(root):
    headers = templates(root)
    for name, case in cases():
        image, vectors = program(case, headers[case['width']])
        guest = IdentityGuest(case, image)
        export = case['export']
        api = case['module'] + '.' + export
        activity = callbacks()[METHODS[export[:-1]]]
        observed = []
        for vector in vectors:
            guest.last_error = POISON
            result = activity(guest, guest, api, None, vector['arguments'])
            observed.append(dict(result=result, last_error=guest.last_error,
                memory=[(address, guest.mem_read(address, len(raw) // 2).hex())
                        for address, raw in vector['memory']]))
        yield dict(case=name, expected=vectors, observed=observed)
