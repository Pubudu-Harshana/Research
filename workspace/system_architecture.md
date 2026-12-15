import sys
class SystemArchitecture:
    def __init__(self):
        self.components = []
    
def add_component(self, component):
        self.components.append(component)
    
def remove_component(self, component):
        if component in self.components:
            self.components.remove(component)
    
def display_components(self):
        for i, component in enumerate(self.components):
            print(f