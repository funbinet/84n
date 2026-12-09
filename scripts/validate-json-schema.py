import json,sys
from pathlib import Path
# minimal validator for our simple schemas (no external deps)
def validate(schema, data, path='$'):
    t=schema.get('type')
    if t=='object':
        if not isinstance(data, dict): return [f'{path}: expected object']
        errs=[]
        for k in schema.get('required',[]):
            if k not in data: errs.append(f'{path}: missing {k}')
        props=schema.get('properties',{})
        for k,v in data.items():
            if k in props: errs+=validate(props[k], v, path+'.'+k)
        if schema.get('additionalProperties') is False:
            for k in data:
                if k not in props: errs.append(f'{path}: extra {k}')
        return errs
    if t=='array':
        if not isinstance(data, list): return [f'{path}: expected array']
        errs=[]
        item=schema.get('items')
        if item:
            for i,x in enumerate(data): errs+=validate(item,x,f'{path}[{i}]')
        return errs
    if t=='string':
        return [] if isinstance(data,str) else [f'{path}: expected string']
    if t in ('number','integer'):
        return [] if isinstance(data,(int,float)) and not isinstance(data,bool) else [f'{path}: expected number']
    if isinstance(t,list):
        ok=False
        for tt in t:
            if not validate({**schema,'type':tt}, data, path): ok=True; break
        return [] if ok else [f'{path}: expected one of {t}']
    if 'anyOf' in schema:
        for s in schema['anyOf']:
            if not validate(s,data,path): return []
        return [f'{path}: anyOf failed']
    return []

if __name__=='__main__':
    schema=json.load(open(sys.argv[1]))
    data=json.load(open(sys.argv[2]))
    errs=validate(schema,data)
    if errs:
        print('\n'.join(errs)); sys.exit(1)
    print('OK')
