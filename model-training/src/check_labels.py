import pandas as pd

test_data = pd.read_csv('../datasets/UNSW_NB15_testing-set.csv')
print("Unique labels:", test_data['label'].unique())
print("\nLabel value counts:")
print(test_data['label'].value_counts())
print("\nAttack categories:", test_data['attack_cat'].unique())
print("\nAttack category counts:")
print(test_data['attack_cat'].value_counts())
